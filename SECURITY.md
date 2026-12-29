# Security Policy

## Architecture safeguards
- **Least privilege**: The web server runs as the unprivileged `friday` user. It never runs as root.
- **Single firewall boundary**: UFW is called only via `/usr/local/libexec/friday-fw-helper` (root-owned, sole sudoers rule). The helper validates strict IPv4/IPv6 syntax and independently re-checks loopback, link-local, multicast, unspecified, `/var/lib/friday/protected_ips.txt`, local server IPs, default gateway, DNS servers, and `/var/ossec/etc/client.keys` before executing `ufw`.
- **No shell injection / SQL injection**: Subprocess calls always pass argument lists with `shell=False`. All SQLite queries use parameterised `?` placeholders.
- **XSS defense**: Alert text and logs are treated as hostile. The frontend renders strictly with `textContent` and never uses `innerHTML`, `outerHTML`, `insertAdjacentHTML`, or `document.write`. Responses set a strict Content Security Policy (`script-src 'self'`).
- **Authentication**: Argon2id password hashes (`argon2-cffi`), no default password, SHA-256 hashed session tokens stored in SQLite, `HttpOnly` + `SameSite=Lax` + `Secure` (by default) cookies, CSRF header validation on every mutating request, login rate limiting, and server-side role checks on all admin endpoints.
- **Data hygiene**: Real Wazuh logs inside `datasets/` are excluded by `.gitignore`. Never commit real logs, IPs, credentials, or TLS private keys.

## Operational cautions
- Keep **Dry-Run Mode** enabled while verifying `rules.yaml` and training on historical datasets.
- Use the **Kill Switch** in **Admin** to halt auto-blocking immediately if unexpected blocks occur.
- Always retain console access when modifying UFW rules on a remote server.
- Source IP spoofing (especially in SYN floods) can cause innocent addresses to trigger alerts; review tickets carefully.
