#!/usr/bin/env bash
set -euo pipefail

# Friday installer for Ubuntu / Linux Mint
# Always review this script before running with sudo.

INSTALL_DIR="/opt/friday"
CONFIG_DIR="/etc/friday"
DATA_DIR="/var/lib/friday"
CERT_DIR="/etc/friday/certs"
HELPER_DST="/usr/local/libexec/friday-fw-helper"
SUDOERS_DST="/etc/sudoers.d/friday"
SERVICE_DST="/etc/systemd/system/friday.service"
SERVICE_USER="friday"
WAZUH_ALERTS="/var/ossec/logs/alerts/alerts.json"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: Run install.sh as root (sudo ./install.sh)." >&2
  exit 1
fi

if ! command -v apt-get >/dev/null 2>&1; then
  echo "ERROR: This installer targets Ubuntu / Linux Mint (apt-get required)." >&2
  exit 1
fi

echo "=== Friday Installer (Ubuntu / Linux Mint) ==="
echo "This will install Friday into ${INSTALL_DIR} (HTTPS on port 8443)."

# 1. Dependencies
apt-get update -qq
apt-get install -y python3 python3-venv python3-pip ufw openssl curl

# Verify Python >= 3.10
python3 - <<'PY'
import sys
if sys.version_info < (3, 10):
    print(f"ERROR: Python 3.10+ required, found {sys.version.split()[0]}", file=sys.stderr)
    raise SystemExit(1)
PY

# 2. Create unprivileged service user (in wazuh group if it exists)
if ! id "${SERVICE_USER}" >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin "${SERVICE_USER}"
  echo "Created service user: ${SERVICE_USER}"
fi
if getent group wazuh >/dev/null 2>&1; then
  usermod -aG wazuh "${SERVICE_USER}"
  echo "Added ${SERVICE_USER} to wazuh group for reading alerts.json."
else
  echo "WARNING: 'wazuh' group not found. Make sure Wazuh manager is installed."
fi

# 3. Copy application files (no test fixtures or local datasets)
mkdir -p "${INSTALL_DIR}" "${INSTALL_DIR}/datasets" "${CONFIG_DIR}" "${DATA_DIR}" "${CERT_DIR}"
rm -rf "${INSTALL_DIR}/friday"
cp -r "${SRC_DIR}/friday" "${INSTALL_DIR}/friday"
cp "${SRC_DIR}/requirements.txt" "${SRC_DIR}/pyproject.toml" "${INSTALL_DIR}/"
if [[ ! -f "${INSTALL_DIR}/rules.yaml" ]]; then
  cp "${SRC_DIR}/rules.yaml" "${INSTALL_DIR}/rules.yaml"
else
  echo "Keeping existing ${INSTALL_DIR}/rules.yaml (new default saved to rules.yaml.new)."
  cp "${SRC_DIR}/rules.yaml" "${INSTALL_DIR}/rules.yaml.new"
fi
if [[ -f "${SRC_DIR}/datasets/README.md" && ! -f "${INSTALL_DIR}/datasets/README.md" ]]; then
  cp "${SRC_DIR}/datasets/README.md" "${INSTALL_DIR}/datasets/README.md"
fi

chown -R root:root "${INSTALL_DIR}"
chmod -R a+rX "${INSTALL_DIR}"
chown "${SERVICE_USER}:${SERVICE_USER}" "${INSTALL_DIR}/datasets"
chmod 750 "${INSTALL_DIR}/datasets"
chown "${SERVICE_USER}:${SERVICE_USER}" "${DATA_DIR}"
chmod 750 "${DATA_DIR}"

# 4. Python virtual environment
python3 -m venv "${INSTALL_DIR}/.venv"
"${INSTALL_DIR}/.venv/bin/pip" install --upgrade pip -q
"${INSTALL_DIR}/.venv/bin/pip" install -r "${INSTALL_DIR}/requirements.txt" -q

# 5. Root-owned firewall helper & sole sudoers entry
install -o root -g root -m 0755 "${SRC_DIR}/bin/friday-fw-helper" "${HELPER_DST}"
python3 -m py_compile "${HELPER_DST}"
install -o root -g root -m 0440 "${SRC_DIR}/deploy/sudoers-friday" "${SUDOERS_DST}"
visudo -cf "${SUDOERS_DST}"

# 6. Admin IP & config
ADMIN_IP_YAML="[]"
if [[ ! -f "${CONFIG_DIR}/config.yaml" ]]; then
  while true; do
    read -r -p "Your admin IP or CIDR to always protect (optional, press Enter to skip): " ADMIN_IP
    if [[ -z "${ADMIN_IP}" ]]; then
      break
    fi
    if NORMALIZED_IP="$(python3 - "${ADMIN_IP}" <<'PY'
import ipaddress, sys
raw = sys.argv[1].strip()
if "/" in raw:
    print(str(ipaddress.ip_network(raw, strict=False)))
else:
    print(str(ipaddress.ip_address(raw)))
PY
)"; then
      ADMIN_IP_YAML="[\"${NORMALIZED_IP}\"]"
      break
    else
      echo "Invalid IP or CIDR. Example: 192.168.1.50 or 192.168.1.0/24"
    fi
  done

  cat > "${CONFIG_DIR}/config.yaml" <<EOF
host: "0.0.0.0"
port: 8443
db_path: "${DATA_DIR}/friday.db"
alerts_path: "${WAZUH_ALERTS}"
rules_path: "${INSTALL_DIR}/rules.yaml"
datasets_dir: "${INSTALL_DIR}/datasets"
protected_ips_file: "${DATA_DIR}/protected_ips.txt"
wazuh_client_keys_path: "/var/ossec/etc/client.keys"
tls_cert_path: "${CERT_DIR}/server.crt"
tls_key_path: "${CERT_DIR}/server.key"
cookie_secure: true
session_ttl_hours: 12
login_rate_limit_max: 5
login_rate_limit_window_seconds: 300
poll_interval_seconds: 1.0
enable_live_reader: true
fw_helper_path: "${HELPER_DST}"
use_sudo_for_fw_helper: true
dry_run: true
kill_switch: false
auto_block_enabled: true
max_auto_blocks_per_hour: 10
admin_ips: ${ADMIN_IP_YAML}
EOF
  chown root:"${SERVICE_USER}" "${CONFIG_DIR}/config.yaml"
  chmod 640 "${CONFIG_DIR}/config.yaml"
else
  echo "Keeping existing ${CONFIG_DIR}/config.yaml."
fi

# 7. Self-signed TLS certificate for port 8443 (includes detected server IPs)
if [[ ! -f "${CERT_DIR}/server.crt" || ! -f "${CERT_DIR}/server.key" ]]; then
  HOSTNAME_VAL="$(hostname -f 2>/dev/null || hostname)"
  SAN_VAL="DNS:${HOSTNAME_VAL},DNS:localhost,IP:127.0.0.1"
  for ip in $(hostname -I 2>/dev/null || true); do
    if [[ "${ip}" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
      SAN_VAL="${SAN_VAL},IP:${ip}"
    fi
  done
  openssl req -x509 -newkey rsa:4096 -sha256 -days 365 -nodes \
    -keyout "${CERT_DIR}/server.key" \
    -out "${CERT_DIR}/server.crt" \
    -subj "/CN=${HOSTNAME_VAL}" \
    -addext "subjectAltName=${SAN_VAL}" >/dev/null 2>&1
  chown root:"${SERVICE_USER}" "${CERT_DIR}/server.key" "${CERT_DIR}/server.crt"
  chmod 640 "${CERT_DIR}/server.key"
  chmod 644 "${CERT_DIR}/server.crt"
  echo "Generated self-signed TLS certificate in ${CERT_DIR}."
fi

# 8. Initialize first admin user if none exist yet (no default password)
HAS_USERS="$(sudo -u "${SERVICE_USER}" "${INSTALL_DIR}/.venv/bin/python" - "${CONFIG_DIR}/config.yaml" <<'PY'
import sys
from friday.config import AppConfig
from friday.db import Database
from friday.auth import AuthManager
cfg = AppConfig.load(sys.argv[1])
db = Database(cfg.db_path)
print("yes" if AuthManager(db).has_users() else "no")
db.close()
PY
)"

if [[ "${HAS_USERS}" == "no" ]]; then
  while true; do
    read -r -p "Admin username (3-32 chars, letters/numbers/._-): " ADMIN_USER
    if [[ "${ADMIN_USER}" =~ ^[a-zA-Z0-9._-]{3,32}$ ]]; then
      break
    fi
    echo "Invalid username. Use 3-32 letters, numbers, dots, underscores, or hyphens."
  done
  while true; do
    read -r -s -p "Admin password (min 8 chars): " ADMIN_PASS
    echo
    read -r -s -p "Confirm password: " ADMIN_PASS2
    echo
    if [[ "${ADMIN_PASS}" != "${ADMIN_PASS2}" ]]; then
      echo "Passwords do not match. Try again."
    elif [[ "${#ADMIN_PASS}" -lt 8 ]]; then
      echo "Password must be at least 8 characters. Try again."
    else
      break
    fi
  done
  printf '%s\n' "${ADMIN_PASS}" | sudo -u "${SERVICE_USER}" \
    "${INSTALL_DIR}/.venv/bin/python" -m friday --config "${CONFIG_DIR}/config.yaml" \
    init-admin --username "${ADMIN_USER}" --password-stdin
  unset ADMIN_PASS ADMIN_PASS2
else
  echo "Existing user account(s) detected in ${DATA_DIR}/friday.db; skipping admin creation."
fi

# 9. Verify Wazuh alerts.json readability
if [[ -f "${WAZUH_ALERTS}" ]]; then
  if sudo -u "${SERVICE_USER}" test -r "${WAZUH_ALERTS}"; then
    echo "Verified: ${SERVICE_USER} can read ${WAZUH_ALERTS}."
  else
    echo "WARNING: ${SERVICE_USER} cannot read ${WAZUH_ALERTS}. Check group membership and file permissions."
  fi
else
  echo "NOTE: ${WAZUH_ALERTS} does not exist yet. Live reading will begin automatically once Wazuh writes it."
fi

# 10. UFW review before enabling
echo ""
echo "Planned UFW rules (required ports kept reachable):"
echo "  - 22/tcp    (SSH)"
echo "  - 1514/tcp  (Wazuh agent events)"
echo "  - 1515/tcp  (Wazuh agent registration)"
echo "  - 55000/tcp (Wazuh API)"
echo "  - 443/tcp   (Wazuh dashboard)"
echo "  - 8443/tcp  (Friday dashboard)"
read -r -p "Do you run another web service on port 80/tcp to keep open? [y/N]: " KEEP_HTTP
read -r -p "Apply these UFW allow rules and enable UFW now? [y/N]: " APPLY_UFW
if [[ "${APPLY_UFW}" =~ ^[Yy]$ ]]; then
  ufw allow 22/tcp comment "SSH"
  ufw allow 1514/tcp comment "Wazuh agents"
  ufw allow 1515/tcp comment "Wazuh registration"
  ufw allow 55000/tcp comment "Wazuh API"
  ufw allow 443/tcp comment "Wazuh dashboard"
  ufw allow 8443/tcp comment "Friday dashboard"
  if [[ "${KEEP_HTTP}" =~ ^[Yy]$ ]]; then
    ufw allow 80/tcp comment "HTTP web service"
  fi
  ufw --force enable
  ufw status numbered
else
  echo "Skipped enabling UFW. Dry-run mode remains ON by default."
fi

# 11. Install, start, and verify systemd service
install -o root -g root -m 0644 "${SRC_DIR}/deploy/friday.service" "${SERVICE_DST}"
systemctl daemon-reload
systemctl enable friday.service
systemctl restart friday.service

echo "Waiting for Friday to start..."
HEALTH_OK="no"
for _ in $(seq 1 15); do
  if curl -skf https://127.0.0.1:8443/api/health >/dev/null 2>&1; then
    HEALTH_OK="yes"
    break
  fi
  sleep 1
done

if [[ "${HEALTH_OK}" == "yes" ]]; then
  FIRST_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
  DISPLAY_IP="${FIRST_IP:-<SERVER-IP>}"
  echo ""
  echo "Friday installed and healthy!"
  echo "Open: https://${DISPLAY_IP}:8443 (dry-run mode is ON by default)"
  echo "Upload past alerts.json logs from the Train tab, or copy them into ${INSTALL_DIR}/datasets/."
  echo "Check service status: systemctl status friday"
else
  echo "ERROR: Friday did not pass health check on https://127.0.0.1:8443/api/health." >&2
  journalctl -u friday -n 40 --no-pager >&2 || true
  exit 1
fi
