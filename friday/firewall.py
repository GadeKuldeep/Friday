"""Safe firewall adapter calling only the root-owned friday-fw-helper without shell=True."""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path

from friday.protected_ips import ProtectedIPManager, validate_ip


@dataclass(frozen=True)
class FirewallResult:
    ok: bool
    dry_run: bool
    action: str
    ip: str
    message: str


class FirewallController:
    """Enforces IP validation, protected list checks, dry-run mode, and helper invocation."""

    def __init__(
        self,
        protected: ProtectedIPManager,
        *,
        helper_path: str = "/usr/local/libexec/friday-fw-helper",
        use_sudo: bool = True,
    ) -> None:
        self.protected = protected
        self.helper_path = helper_path.strip()
        self.use_sudo = use_sudo

    def _build_cmd(self, action: str, ip: str) -> list[str]:
        if action not in {"block", "unblock", "status"}:
            raise ValueError(f"Unsupported firewall action: {action!r}")
        if not self.helper_path:
            raise RuntimeError("Firewall helper path is not configured")
        cmd = [self.helper_path, action, ip]
        if self.use_sudo:
            cmd = ["sudo", "-n", *cmd]
        return cmd

    def block(self, ip_str: str, *, dry_run: bool) -> FirewallResult:
        try:
            addr = validate_ip(ip_str)
        except ValueError as exc:
            return FirewallResult(False, dry_run, "block", ip_str, f"Invalid IP: {exc}")

        normalized = str(addr)
        is_prot, prot_reason = self.protected.check_protected(normalized)
        if is_prot:
            return FirewallResult(
                False,
                dry_run,
                "block",
                normalized,
                f"Refused to block protected IP {normalized}: {prot_reason}.",
            )

        if dry_run:
            return FirewallResult(
                True,
                True,
                "block",
                normalized,
                f"Dry-run: would run UFW deny rule for {normalized}.",
            )

        if not self.helper_path or not Path(self.helper_path).exists():
            return FirewallResult(
                False,
                False,
                "block",
                normalized,
                f"Firewall helper not found at {self.helper_path!r}. Enable dry-run mode or run install.sh.",
            )

        try:
            cmd = self._build_cmd("block", normalized)
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
                shell=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return FirewallResult(False, False, "block", normalized, f"Helper error: {exc}")

        output = (proc.stdout or proc.stderr or "").strip()
        if proc.returncode != 0:
            return FirewallResult(
                False,
                False,
                "block",
                normalized,
                output or f"Firewall helper exited with code {proc.returncode}",
            )
        return FirewallResult(True, False, "block", normalized, output or f"Blocked {normalized} in UFW.")

    def unblock(self, ip_str: str, *, dry_run: bool) -> FirewallResult:
        try:
            addr = validate_ip(ip_str)
        except ValueError as exc:
            return FirewallResult(False, dry_run, "unblock", ip_str, f"Invalid IP: {exc}")

        normalized = str(addr)
        if dry_run:
            return FirewallResult(
                True,
                True,
                "unblock",
                normalized,
                f"Dry-run: would remove UFW deny rule for {normalized}.",
            )

        if not self.helper_path or not Path(self.helper_path).exists():
            return FirewallResult(
                False,
                False,
                "unblock",
                normalized,
                f"Firewall helper not found at {self.helper_path!r}. Enable dry-run mode or run install.sh.",
            )

        try:
            cmd = self._build_cmd("unblock", normalized)
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
                shell=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return FirewallResult(False, False, "unblock", normalized, f"Helper error: {exc}")

        output = (proc.stdout or proc.stderr or "").strip()
        if proc.returncode != 0:
            return FirewallResult(
                False,
                False,
                "unblock",
                normalized,
                output or f"Firewall helper exited with code {proc.returncode}",
            )
        return FirewallResult(True, False, "unblock", normalized, output or f"Unblocked {normalized} in UFW.")
