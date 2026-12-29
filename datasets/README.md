# Datasets Folder

Paste your previously collected Wazuh `alerts.json` log files into this folder.

Supported file formats:
- `.json` (JSON Lines — one Wazuh alert JSON object per line, matching `/var/ossec/logs/alerts/alerts.json`)
- `.jsonl` (same JSON Lines format)
- `.log` (JSON Lines exported from Wazuh archives/alerts)
- Also accepts a JSON array (`[ {...}, {...} ]`) if exported that way.

## How to train Friday on your collected logs
1. Copy one or more files here, for example:
   - `datasets/day1-alerts.json`
   - `datasets/day2-alerts.json`
2. Start Friday and open the dashboard.
3. Open the **Train** tab.
4. Select your file and click **Load Dataset**.
5. Friday groups the alerts by source IP and shows them **one by one**.
6. Click **Block** or **Allow** (or **Skip**) for each IP.
   - Each decision immediately trains Friday's k-NN model.
   - On subsequent IPs, Friday displays its live prediction and similarity score before you click, so you can watch it learn from your responses.

## Privacy note
Everything inside `datasets/` (except this README) is ignored by Git so real IPs, hostnames, and logs are never accidentally committed.
