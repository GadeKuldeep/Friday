"""Protected IP validation, system discovery, and safe sync for the firewall helper."""

from __future__ import annotations

import ipaddress
import re
import socket
import subprocess
from pathlib import Path
from typing import Any

from friday.db import Database, utc_now_iso

IPAddr = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNet = ipaddress.IPv4Network | ipaddress.IPv6Network

LOOPBACK_NETWORKS = ("127.0.0.0/8", "::1/128")


def validate_ip(value: str) -> IPAddr:
    """Strictly parse a single IPv4 or IPv6 address (no CIDR, no whitespace tricks)."""
    if not isinstance(value, str):
        raise ValueError("IP address must be a string")
    text = value.strip()
    if not text or "/" in text or "%" in text:
        raise ValueError(f"Invalid IP address: {value!r}")
    return ipaddress.ip_address(text)


def normalize_entry(value: str) -> tuple[str, str]:
    """Validate an IP or CIDR network entry and return (normalized_str, kind)."""
    if not isinstance(value, str):
        raise ValueError("Entry must be a string")
    text = value.strip()
    if not text or "%" in text:
        raise ValueError(f"Invalid IP/CIDR entry: {value!r}")
    if "/" in text:
        net = ipaddress.ip_network(text, strict=False)
        return str(net), "cidr"
    addr = ipaddress.ip_address(text)
    return str(addr), "ip"


def parse_wazuh_client_keys(path: str | Path) -> list[str]:
    """Extract registered Wazuh agent IPs from /var/ossec/etc/client.keys."""
    p = Path(path)
    if not p.is_file():
        return []
    found: list[str] = []
    try:
        for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            parts = stripped.split()
            if len(parts) < 3:
                continue
            candidate = parts[2]
            if candidate.lower() in {"any", "0.0.0.0/0"}:
                continue
            try:
                norm, _ = normalize_entry(candidate)
                found.append(norm)
            except ValueError:
                continue
    except OSError:
        return []
    return found


def parse_resolv_conf(path: str | Path = "/etc/resolv.conf") -> list[str]:
    """Extract nameserver IPs from /etc/resolv.conf."""
    p = Path(path)
    if not p.is_file():
        return []
    found: list[str] = []
    try:
        for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
            match = re.match(r"^\s*nameserver\s+(\S+)", line)
            if not match:
                continue
            try:
                addr = validate_ip(match.group(1))
                found.append(str(addr))
            except ValueError:
                continue
    except OSError:
        return []
    return found


def discover_default_gateways() -> list[str]:
    """Discover default gateway IP(s) on Linux without shell=True."""
    gateways: list[str] = []
    # Method 1: /proc/net/route (Linux IPv4 default route)
    route_path = Path("/proc/net/route")
    if route_path.is_file():
        try:
            for line in route_path.read_text(encoding="utf-8", errors="ignore").splitlines()[1:]:
                fields = line.split()
                if len(fields) >= 3 and fields[1] == "00000000":
                    gw_hex = fields[2]
                    if len(gw_hex) == 8 and gw_hex != "00000000":
                        octets = [str(int(gw_hex[i : i + 2], 16)) for i in (6, 4, 2, 0)]
                        gw_ip = ".".join(octets)
                        validate_ip(gw_ip)
                        gateways.append(gw_ip)
        except (OSError, ValueError):
            pass

    # Method 2: `ip route show default` fallback
    if not gateways:
        try:
            proc = subprocess.run(
                ["ip", "route", "show", "default"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            for match in re.finditer(r"\bvia\s+(\S+)", proc.stdout or ""):
                try:
                    gateways.append(str(validate_ip(match.group(1))))
                except ValueError:
                    continue
        except (OSError, subprocess.SubprocessError):
            pass

    return list(dict.fromkeys(gateways))


def discover_local_server_ips() -> list[str]:
    """Discover local non-loopback IP addresses assigned to this host."""
    found: list[str] = []
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None):
            raw = info[4][0]
            try:
                addr = validate_ip(raw)
                if not addr.is_loopback and not addr.is_unspecified:
                    found.append(str(addr))
            except ValueError:
                continue
    except OSError:
        pass

    # Also inspect `hostname -I` on Linux if available
    try:
        proc = subprocess.run(
            ["hostname", "-I"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        for token in (proc.stdout or "").split():
            try:
                addr = validate_ip(token)
                if not addr.is_loopback and not addr.is_unspecified:
                    found.append(str(addr))
            except ValueError:
                continue
    except (OSError, subprocess.SubprocessError):
        pass

    return list(dict.fromkeys(found))


def ip_matches_entry(addr: IPAddr, entry: str) -> bool:
    """Return True if addr equals or lies inside the protected IP/CIDR entry."""
    try:
        if "/" in entry:
            net = ipaddress.ip_network(entry, strict=False)
            return addr.version == net.version and addr in net
        other = ipaddress.ip_address(entry)
        return addr == other
    except ValueError:
        return False


class ProtectedIPManager:
    """Manages protected IPs/CIDRs across loopback, server, gateway, DNS, agents, admin, and DB."""

    def __init__(
        self,
        db: Database,
        *,
        protected_file: Path | None = None,
        wazuh_client_keys_path: Path | None = None,
        admin_ips: list[str] | None = None,
    ) -> None:
        self.db = db
        self.protected_file = protected_file
        self.wazuh_client_keys_path = wazuh_client_keys_path
        self.configured_admin_ips = list(admin_ips or [])

    def seed_defaults(self) -> None:
        """Seed built-in protected entries into SQLite idempotently."""
        for net in LOOPBACK_NETWORKS:
            self._upsert_entry(net, source="system", note="Loopback interface")

        for ip in self.configured_admin_ips:
            try:
                self._upsert_entry(ip, source="admin_config", note="Configured admin IP")
            except ValueError:
                continue

        self.refresh_system_entries()
        self.sync_protected_file()

    def refresh_system_entries(self) -> dict[str, list[str]]:
        """Discover server, gateway, DNS, and Wazuh agent IPs and store them in SQLite."""
        discovered: dict[str, list[str]] = {
            "server": discover_local_server_ips(),
            "gateway": discover_default_gateways(),
            "dns": parse_resolv_conf(),
            "wazuh_agent": (
                parse_wazuh_client_keys(self.wazuh_client_keys_path)
                if self.wazuh_client_keys_path
                else []
            ),
        }
        notes = {
            "server": "This server interface IP",
            "gateway": "Default gateway",
            "dns": "DNS server (/etc/resolv.conf)",
            "wazuh_agent": "Registered Wazuh agent",
        }
        for source, entries in discovered.items():
            for entry in entries:
                try:
                    self._upsert_entry(entry, source=source, note=notes[source])
                except ValueError:
                    continue
        self.sync_protected_file()
        return discovered

    def _upsert_entry(self, entry: str, *, source: str, note: str = "") -> dict[str, Any]:
        norm, kind = normalize_entry(entry)
        existing = self.db.fetchone("SELECT * FROM protected_ips WHERE entry = ?", (norm,))
        if existing:
            return existing
        now = utc_now_iso()
        cur = self.db.execute(
            """
            INSERT INTO protected_ips(entry, kind, source, note, created_at)
            VALUES(?, ?, ?, ?, ?)
            """,
            (norm, kind, source, note.strip(), now),
        )
        return self.db.fetchone("SELECT * FROM protected_ips WHERE id = ?", (cur.lastrowid,)) or {
            "entry": norm,
            "kind": kind,
            "source": source,
            "note": note,
        }

    def list_entries(self) -> list[dict[str, Any]]:
        return self.db.fetchall("SELECT * FROM protected_ips ORDER BY source ASC, entry ASC")

    def add_entry(self, entry: str, note: str = "", source: str = "manual") -> dict[str, Any]:
        norm, kind = normalize_entry(entry)
        now = utc_now_iso()
        existing = self.db.fetchone("SELECT * FROM protected_ips WHERE entry = ?", (norm,))
        if existing:
            raise ValueError(f"{norm} is already in the protected list")
        cur = self.db.execute(
            """
            INSERT INTO protected_ips(entry, kind, source, note, created_at)
            VALUES(?, ?, ?, ?, ?)
            """,
            (norm, kind, source, note.strip(), now),
        )
        self.sync_protected_file()
        return self.db.fetchone("SELECT * FROM protected_ips WHERE id = ?", (cur.lastrowid,)) or {}

    def remove_entry(self, entry_id: int) -> dict[str, Any]:
        row = self.db.fetchone("SELECT * FROM protected_ips WHERE id = ?", (entry_id,))
        if not row:
            raise KeyError("Protected entry not found")
        if row["entry"] in LOOPBACK_NETWORKS or row["source"] == "system":
            raise ValueError("Built-in loopback entries cannot be removed")
        self.db.execute("DELETE FROM protected_ips WHERE id = ?", (entry_id,))
        self.sync_protected_file()
        return row

    def check_protected(self, ip_str: str) -> tuple[bool, str]:
        """Return (is_protected, reason). Always blocks invalid, loopback, multicast, unspecified, link-local."""
        try:
            addr = validate_ip(ip_str)
        except ValueError as exc:
            return True, str(exc)

        if addr.is_loopback:
            return True, "loopback address"
        if addr.is_unspecified:
            return True, "unspecified address"
        if addr.is_multicast:
            return True, "multicast address"
        if addr.is_link_local:
            return True, "link-local address"

        for row in self.list_entries():
            if ip_matches_entry(addr, row["entry"]):
                label = row["note"] or row["source"] or row["entry"]
                return True, f"protected entry {row['entry']} ({label})"

        # Dynamic safety check for Wazuh client.keys even if not yet synced
        if self.wazuh_client_keys_path:
            for agent_ip in parse_wazuh_client_keys(self.wazuh_client_keys_path):
                if ip_matches_entry(addr, agent_ip):
                    return True, f"registered Wazuh agent ({agent_ip})"

        return False, ""

    def sync_protected_file(self) -> None:
        """Write current protected IP/CIDR entries to a plain text file for friday-fw-helper."""
        if not self.protected_file:
            return
        try:
            self.protected_file.parent.mkdir(parents=True, exist_ok=True)
            entries = list(LOOPBACK_NETWORKS)
            for row in self.list_entries():
                if row["entry"] not in entries:
                    entries.append(row["entry"])
            content = "\n".join(entries) + "\n"
            tmp = self.protected_file.with_suffix(".tmp")
            tmp.write_text(content, encoding="utf-8")
            tmp.replace(self.protected_file)
        except OSError:
            # Non-fatal when running in restricted environments; helper also checks system state.
            pass
