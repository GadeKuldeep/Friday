<div align="center">

# Friday — Automated Wazuh & Snort SOAR with Explainable k-NN

**Turn raw Wazuh & Snort alerts into human-governed, automated UFW firewall decisions.**  
*Review an IP once — Friday matches and blocks similar attacker behavior automatically.*

[![Python 3.10+](https://shields.io)](https://python.org)
[![FastAPI](https://shields.io)](https://tiangolo.com)
[![Wazuh](https://shields.io)](https://wazuh.com)
[![Snort](https://shields.io)](https://snort.org)
[![License: MIT](https://shields.io)](LICENSE)

[Quick Start](#install-from-github-ubuntu--linux-mint) • [Architecture](#architecture) • [Features](#features) • [Safety Guardrails](#safety-guardrails)

</div>

---

<!-- 💡 PRO TIP: Record a 15-second GIF of you reviewing an IP in the Train tab and watching Friday auto-block a match, upload it to assets/demo.gif, and uncomment the line below! -->
<!-- ![Friday Dashboard Demo](assets/demo.gif) -->

## Why Friday?

Security Operations Centers (SOCs) and self-hosted servers drown in repetitive alerts—SSH brute-forcing, port scans, and web probing. Traditional automated blocking is either too rigid (static thresholds) or an opaque "black-box" AI you can't trust on production servers.

**Friday** bridges the gap as a lightweight, self-hosted **SOAR (Security Orchestration, Automation, and Response)** engine:
* **No black-box ML:** Uses explainable **k-Nearest Neighbors (k-NN)** cosine similarity trained strictly on *your* confirmed analyst decisions.
* **Plain-English reasoning:** Every automated block comes with a human-readable explanation and a review ticket.
* **Zero-bloat architecture:** Runs locally on SQLite and FastAPI with a zero-build HTML/CSS/JS dashboard.

---

## Architecture

```mermaid
flowchart LR
    A[Wazuh & Snort<br/>alerts.json] -->|Live Tail / Replay| B(Rolling 60-Min<br/>7-Feature Profiler)
    B --> C{Explainable k-NN<br/>Cosine Similarity >= 0.90}
    C -->|New Behavior| D[SOC Dashboard<br/>Analyst Review]
    D -->|Block / Allow| E[(Confirmed<br/>Training Set)]
    E -.-> C
    C -->|Matches Blocked Profile| F[Safety Guardrails<br/>Protected IPs & Rate Limit]
    F -->|Verified| G[Least-Privilege<br/>UFW Helper]
    G --> H[Auto-Block IP &<br/>Open Review Ticket]
```

---

## How It Works

1. **Ingest Alerts:** Wazuh and Snort write JSON alerts to `/var/ossec/logs/alerts/alerts.json` (or upload historical logs in the **Train** tab / `datasets/`).
2. **Behavior Profiling:** Friday groups alerts by source IP and builds a rolling **60-minute behavioral vector** across 7 security features configured in `rules.yaml`.
3. **Human-in-the-Loop Triage:** Review each IP—live in the dashboard or step-by-step in the **Train** tab—and label it **Block** or **Allow**.
4. **Autonomous Matching:** After your first confirmed **Block**, new IPs matching that behavioral profile (`cosine similarity >= 0.90` and minimum alert thresholds met) are automatically blocked.
5. **Audit & Feedback Loop:** Every auto-block opens a **Ticket** showing the matched reference IP, similarity score, and raw alerts so you can either **Confirm** (reinforcing the model) or **Unblock** (saving an `Allow` exception).

---

## Features

* **Live Wazuh & Snort Log Tailer:** Continuously monitors `/var/ossec/logs/alerts/alerts.json`, seamlessly survives log rotation/truncation, resumes state after restarts, and deduplicates events by alert `id`.
* **Interactive Dataset Replay (`datasets/`):** Upload saved Wazuh `alerts.json` files directly from the **Train** tab (or drop them into `/opt/friday/datasets/`) to simulate attacks and watch Friday's live k-NN predictions evolve with every click.
* **Explainable k-NN Threat Matching:** Computes cosine similarity exclusively against verified analyst labels (`block` / `allow`), generating a clear one-sentence explanation for every automated action.
* **Zero-Dependency SOC Dashboard:** Fast, self-contained HTML/CSS/JS interface (no Node.js build step, no external CDNs) featuring **All**, **New**, **Needs Review**, **Tickets**, **Blocked**, **Train**, and **Admin** views.
* **Enterprise-Grade Auth & Auditing:** Secured with Argon2 password hashing, `HttpOnly`/`SameSite`/`Secure` cookies, CSRF protection, login rate limiting, server-side RBAC (`admin` vs. `analyst`), and full action audit logs.
* **Least-Privilege Firewall Execution:** The web service runs as an unprivileged `friday` system user; firewall modifications execute exclusively through a root-owned `/usr/local/libexec/friday-fw-helper` binary with strict IP validation.

---

## Safety Guardrails

Built to prevent accidental self-lockouts and runaway firewall rules:
* **Dry-Run Mode (ON by default):** Test and tune Friday safely on live traffic without dropping packets until you are ready.
* **Protected IP Allowlist:** Automatically shields loopback addresses, the host server, default gateway, DNS servers, admin IPs, and registered Wazuh agents.
* **Hourly Circuit Breaker:** Automatically pauses auto-blocking if the hourly block limit is exceeded (default: `10 IPs/hour`).
* **Emergency Kill Switch:** One-click global pause for all automated firewall enforcement directly from the dashboard.

---

## Install from GitHub (Ubuntu / Linux Mint)

### Prerequisites
* Ubuntu or Linux Mint with a running **Wazuh Manager**
* **UFW** (Uncomplicated Firewall) enabled
* **Python 3.10+** and `sudo` privileges

### Quick Setup
```bash
git clone https://github.com/GadeKuldeep/Friday.git
cd Friday
less install.sh          # inspect installer before running
chmod +x install.sh uninstall.sh bin/friday-fw-helper
sudo ./install.sh
```

Once installed, `friday.service` starts automatically via `systemd` and serves the dashboard over HTTPS at:
```text
https://<YOUR-SERVER-IP>:8443
```
See [INSTALL.md](INSTALL.md) for configuration options, TLS certificates, and troubleshooting.

---

## Project Layout

```text
Friday/
├── bin/
│   └── friday-fw-helper     # Root-owned UFW helper script (sole sudoers entry)
├── datasets/                # Drop collected Wazuh alerts.json files here for replay
├── deploy/                  # systemd service unit & sudoers policy
├── friday/                  # FastAPI backend, SQLite layer, k-NN matcher, auth & UI
├── tests/                   # Automated pytest suite & isolated fixtures
├── config.example.yaml      # Example runtime configuration
├── rules.yaml               # Editable mapping of Wazuh/Snort rules to 7 features
├── install.sh               # Automated Ubuntu/Mint installation script
└── uninstall.sh             # Clean uninstallation script
```

---

## Known Limitations

* **Host-level protection:** Enforces UFW rules strictly on the local server where Friday is deployed.
* **Supervised learning boundary:** Only matches behaviors similar to previously reviewed alerts; novel attack vectors require initial human triage.
* **Persistent blocks:** Auto-blocked IPs remain blocked in UFW until manually unblocked by an analyst.
* **IP spoofing caveat:** Spoofed source IPs (e.g., stateless SYN floods) can trigger false-positive blocks—always validate in **Dry-Run Mode** before enabling live enforcement.

---

## Contributing & Security

* Found a bug or want to add new rule mappings to `rules.yaml`? Pull requests and issues are welcome!
* For reporting security vulnerabilities, please review [SECURITY.md](SECURITY.md).

## License

Released under the [MIT License](LICENSE).
