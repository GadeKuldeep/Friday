#!/usr/bin/env bash
set -euo pipefail

# Friday uninstaller for Ubuntu / Linux Mint

INSTALL_DIR="/opt/friday"
CONFIG_DIR="/etc/friday"
DATA_DIR="/var/lib/friday"
HELPER_DST="/usr/local/libexec/friday-fw-helper"
SUDOERS_DST="/etc/sudoers.d/friday"
SERVICE_DST="/etc/systemd/system/friday.service"
SERVICE_USER="friday"

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: Run uninstall.sh as root (sudo ./uninstall.sh)." >&2
  exit 1
fi

echo "=== Friday Uninstaller ==="
systemctl disable --now friday.service 2>/dev/null || true
rm -f "${SERVICE_DST}" "${SUDOERS_DST}" "${HELPER_DST}"
systemctl daemon-reload

read -r -p "Remove Friday-managed UFW deny rules? [y/N]: " REMOVE_FW
if [[ "${REMOVE_FW}" =~ ^[Yy]$ ]]; then
  if command -v ufw >/dev/null 2>&1; then
    while true; do
      NUM="$(ufw status numbered | awk '/friday-managed/ { gsub(/[\[\]]/, "", $1); print $1; exit }')"
      [[ -z "${NUM}" ]] && break
      yes | ufw delete "${NUM}" >/dev/null
    done
    echo "Removed friday-managed UFW rules."
  fi
fi

read -r -p "Remove Friday data, config, certs, and datasets (${DATA_DIR}, ${CONFIG_DIR}, ${INSTALL_DIR})? [y/N]: " REMOVE_DATA
if [[ "${REMOVE_DATA}" =~ ^[Yy]$ ]]; then
  rm -rf "${INSTALL_DIR}" "${CONFIG_DIR}" "${DATA_DIR}"
  if id "${SERVICE_USER}" >/dev/null 2>&1; then
    userdel "${SERVICE_USER}" || true
  fi
  echo "Removed files and service user."
else
  echo "Kept ${INSTALL_DIR}, ${CONFIG_DIR}, and ${DATA_DIR}."
fi

echo "Uninstall complete."
