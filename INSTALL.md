# Installation Guide (Ubuntu / Linux Mint)

## Before you start
- Ubuntu or Linux Mint with the Wazuh manager running
- Console access to the server, in case a firewall rule locks you out
- Verify alerts exist:
  ```bash
  sudo tail -n 1 /var/ossec/logs/alerts/alerts.json
  ```

## Install from GitHub
```bash
git clone https://github.com/GadeKuldeep/Friday.git
cd Friday
less install.sh          # read it before running
chmod +x install.sh uninstall.sh bin/friday-fw-helper
sudo ./install.sh
```

What `install.sh` does:
1. Installs `python3`, `python3-venv`, `python3-pip`, `ufw`, `openssl`, and `curl`, and verifies Python 3.10+.
2. Creates the unprivileged `friday` service user and adds it to the `wazuh` group so it can read `alerts.json`.
3. Installs the app under `/opt/friday`, data under `/var/lib/friday`, and config under `/etc/friday/config.yaml` (preserving existing `config.yaml` and `rules.yaml` on re-runs/upgrades).
4. Installs `/usr/local/libexec/friday-fw-helper` (root-owned) and `/etc/sudoers.d/friday` as the sole sudoers entry, verified with `visudo`.
5. Prompts for your optional admin IP/CIDR (validated before writing) and creates the first admin account (no default password; skipped cleanly if users already exist).
6. Generates a self-signed TLS certificate for HTTPS on port `8443` including detected server IP(s).
7. Verifies whether `friday` can read `/var/ossec/logs/alerts/alerts.json`.
8. Shows the UFW rules to keep open (`22`, `1514`, `1515`, `55000`, `443`, `8443`, plus optional `80`) and asks before enabling UFW.
9. Enables and starts `friday.service` with **dry-run mode enabled** by default, then verifies `https://127.0.0.1:8443/api/health`.

## First use
1. Open `https://SERVER-IP:8443` (accept the self-signed certificate warning).
2. Sign in with the admin account you created.
3. Open **Admin** -> **Protected IPs** and confirm your server, gateway, DNS, Wazuh agents, and admin IP are listed.
4. To train on previously collected logs, open the **Train** tab and click **Upload File** (up to 50 MB) — or copy files directly into `/opt/friday/datasets/` and click **Refresh Files**.
5. When you are ready to enforce real UFW blocks, disable **Dry-Run Mode** in **Admin** -> **Safety & Matching Settings**.

## Managing the service
| Action | Command |
|---|---|
| Service status | `sudo systemctl status friday` |
| Start / stop / restart | `sudo systemctl start\|stop\|restart friday` |
| Live logs | `sudo journalctl -u friday -f` |
| Check firewall | `sudo ufw status numbered` |
| Unblock by hand | `sudo ufw delete deny from IP` |
| Stop auto-blocking immediately | Toggle **Kill Switch** in Admin, or run `sudo systemctl stop friday` |

Stopping the service does not remove existing UFW rules.

## Uninstall
```bash
sudo ./uninstall.sh
```
The uninstaller removes the service, sudoers entry, and helper, and asks before removing `friday-managed` UFW rules and stored data/config/datasets.
