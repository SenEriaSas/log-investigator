# Security Log Investigation Tool

**COMP H2702 – Scripting for Cybersecurity | Individual Project | Scenario A: Security Log Investigation**
Author: Illia Horozhanin

A small SOC-style Python tool that reads the supplied firewall and authentication logs, safely skips malformed lines, detects suspicious activity and produces a ranked investigation summary for a security analyst.

## What it does

1. **Loads and parses** `firewall.log` and `authentication.log` line by line, using regular expressions to extract the fields and `ipaddress` / `datetime` to validate them.
2. **Handles malformed data**: bad lines are skipped, counted, and recorded with their line number and reason, so one bad line never stops the analysis.
3. **Summarises the firewall log**: valid events, ALLOWED/BLOCKED counts, unique source IPs, internal vs external traffic, top blocked source IPs and most targeted ports.
4. **Summarises the authentication log**: LOGIN_SUCCESS / LOGIN_FAILED / ACCOUNT_LOCKED / LOGOUT counts, top failed-login source IPs and most targeted usernames.
5. **Detects attack patterns**:
   - possible account compromise (many failed logins followed by a successful one)
   - brute-force login attempts
   - password spraying (one source trying many accounts)
   - repeated account lockouts
   - targeted port probing and multi-port scanning
   - successful logins from IPs on the suspicious list
   - the same IP appearing in both logs (cross-log correlation)
6. **Scores risk per IP** (HIGH / MEDIUM / LOW) and **ranks the findings**, each with evidence and an analyst note.
7. **Saves the results** to TXT, JSON and CSV, and prints a readable summary to the console.

## Requirements

- Python 3.8 or newer
- No third-party packages. Only the Python standard library is used (`re`, `csv`, `json`, `ipaddress`, `datetime`, `argparse`, `collections`, `os`, `sys`), so `requirements.txt` is intentionally empty and `pip install` is not needed.

## Repository structure

```
log-investigator/
├── log_investigator.py        # main program
├── data/                      # supplied project dataset (synthetic)
│   ├── firewall.log
│   ├── authentication.log
│   ├── suspicious_ips.txt
│   └── DATASET_README.txt
├── test_data/                 # small broken files for testing error handling
│   ├── broken_firewall.log
│   └── bad_suspicious_ips.txt
├── output/                    # example reports produced from the supplied data
│   ├── investigation_report.txt
│   ├── investigation_report.json
│   ├── findings.csv
│   └── ip_risk.csv
├── requirements.txt
└── README.md
```

## How to run

Clone the repository and run the script from the project folder:

```bash
git clone <repository-url>
cd log-investigator
python log_investigator.py
```

On some systems the command is `python3` instead of `python`.

With no arguments, the script uses the files in `data/` and writes its reports to `output/`.

### Command-line options

| Option | Default | Description |
|---|---|---|
| `--firewall` | `data/firewall.log` | Path to the firewall log |
| `--auth` | `data/authentication.log` | Path to the authentication log |
| `--suspicious` | `data/suspicious_ips.txt` | Path to the suspicious IP list |
| `--output` | `output` | Folder for the saved reports |
| `--top` | `5` | Number of items shown in each "top" list |

Examples:

```bash
python log_investigator.py --help
python log_investigator.py --top 10
python log_investigator.py --firewall other/firewall.log --output results
```

### Testing error handling

```bash
# malformed lines and an invalid suspicious-IP list
python log_investigator.py --firewall test_data/broken_firewall.log --suspicious test_data/bad_suspicious_ips.txt

# a missing log file: an error is reported and the other log is still analysed
python log_investigator.py --firewall missing.log

# both logs missing: the script stops with a clear message (exit code 1)
python log_investigator.py --firewall missing.log --auth missing.log
```

## Input formats

```
firewall.log:        2026-10-12 08:00:00 BLOCKED src=203.0.113.55 dst=10.0.0.12 proto=TCP port=22 bytes=0
authentication.log:  2026-10-12 08:10:37 LOGIN_SUCCESS user=carol src=203.0.113.40 host=vpn01 method=ssh_key
suspicious_ips.txt:  one IP address per line (blank lines and lines starting with # are ignored)
```

A line is treated as malformed if it does not match the expected layout, or if it has an invalid timestamp, an unknown action or event, an empty or invalid IP address, an empty username, or a port that is not a number from 0 to 65535.

## Output files

| File | Contents |
|---|---|
| `investigation_report.txt` | Full human-readable summary (same as the console output) |
| `investigation_report.json` | Structured results, including every malformed line with its line number and reason |
| `findings.csv` | Ranked findings: severity, title, source IP, evidence, analyst note |
| `ip_risk.csv` | Risk score, level and evidence for each flagged IP |

## Detection thresholds and risk scoring

Thresholds are set in the `THRESHOLDS` dictionary at the top of `log_investigator.py`, so they can be changed without editing the detection logic:

| Setting | Value | Meaning |
|---|---|---|
| `brute_force_failures` | 10 | failed logins from one IP that count as brute force |
| `spray_distinct_users` | 3 | different accounts targeted by one IP… |
| `spray_min_failures` | 10 | …with at least this many failures, which counts as password spraying |
| `blocked_connections` | 15 | blocked firewall events from one IP that count as probing/scanning |
| `fail_before_success` | 5 | consecutive failures followed by a success that count as a possible compromise |

Each piece of evidence adds points to an IP's score (`RISK_POINTS`): a score of 50 or more is **HIGH**, 25 or more is **MEDIUM**, and anything above 0 is **LOW**. An IP that appears in several detections therefore ranks higher than one seen only once.

## Limitations

- The results show **possible** attacks, not proof. A high failure count can also come from a misconfigured service or a user who forgot their password.
- The thresholds were tuned for this dataset and may need adjusting for real traffic volumes.
- Timestamps are analysed in file order (after sorting). There is no sliding time window, so a slow attack spread over many days is counted in the same way as a fast one.
- IP addresses in the dataset come from documentation ranges (RFC 5737), so they are treated as data only. No addresses are contacted or looked up.

## Data and safety

All data in `data/` is synthetic teaching data supplied with the module. The tool only reads local files and makes no network connections. No API keys or secrets are used or stored.
