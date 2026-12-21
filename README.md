<img width="1920" height="1080" alt="image" src="https://github.com/user-attachments/assets/0a122a70-0154-484e-8852-278f1c957c2c" />
<img width="1920" height="1080" alt="image" src="https://github.com/user-attachments/assets/01dc7566-4aaa-4ff6-9ccb-981e53c50dbe" />
<img width="1920" height="1080" alt="image" src="https://github.com/user-attachments/assets/38c8a50e-2263-43fb-94fc-49f7acc33b48" />
<img width="1920" height="1080" alt="image" src="https://github.com/user-attachments/assets/83b5cfde-811b-4aa2-9979-859ca1a2480f" />
<img width="1920" height="1080" alt="image" src="https://github.com/user-attachments/assets/8b760cd8-6b03-4898-a10c-609229388c4a" />




# SOC Alert Triage & Attack Chain Dashboard

A lightweight, explainable **Security Operations Center (SOC) Alert Triage** web application built with **Python**, **Pandas**, and **Streamlit**. It normalizes multi-source security logs into a unified schema, suppresses noise, maps suspicious activity to **MITRE ATT&CK** tactics, correlates related alerts into multi-stage incidents, and exports ready-to-share incident reports.

> Built as a hands-on blue-team / SIEM portfolio project demonstrating log engineering, detection logic, false-positive management, and GDPR-aware analyst workflows.

---

## Key Features

- **Multi-Source Log Normalization (`ingest.py`)**
  - Parses Linux SSH/sudo (`auth.log`), Firewall CSV (`firewall.csv`), and Windows Event CSV (`windows_events.csv`) into a unified 5-field JSON schema (`timestamp`, `source_ip`, `user`, `event_type`, `raw_message`).
  - Supports both bundled **sample logs** and **drag-and-drop file uploads** directly in the UI.
- **Explainable Risk Scoring & Correlation (`triage.py`)**
  - Assigns transparent point breakdowns to every event and incident (0–100 score, capped).
  - Groups related alerts from the same source IP inside a configurable sliding time window (default: 15 minutes).
  - Filters benign noise and shows exact suppression metrics (`% noise suppressed`).
- **6 MITRE ATT&CK Detection Rules**
  | Rule ID | MITRE ID | Tactic | Description |
  | --- | --- | --- | --- |
  | `NETWORK_SCAN` | `T1046` | Discovery | Denied external probe on restricted/management ports |
  | `BRUTE_FORCE` | `T1110` | Credential Access | SSH password failures and high-rate firewall alerts |
  | `VALID_LOGIN` | `T1078` | Initial Access | Successful login after failures or external Windows logon |
  | `PRIV_ESC` | `T1548` | Privilege Escalation | High-risk `sudo` commands (shells, `useradd`, `passwd`, etc.) |
  | `SCRIPT_EXEC` | `T1059` | Execution | Suspicious PowerShell script execution |
  | `EXFIL_SUSPECT` | `T1041` | Exfiltration | Indicators of data-transfer/staging tools (`rclone`, `certutil`, `scp`, etc.) |
- **Allowlist / False-Positive Tuning**
  - Suppress noisy IPs or detection rules with persistence (`allowlist.json`).
  - One-click **Reset Allowlist** button to restore all rules immediately.
- **GDPR / DSGVO Privacy Mode**
  - Toggle IPv4 host-octet redaction (`203.0.113.xxx`) and deterministic username pseudonymization (`user_a1b2c3`) across the dashboard and exported JSON/Markdown reports.
- **Incident Response & Export**
  - Interactive response checklist per incident.
  - One-click **JSON** and **Markdown** incident report downloads.

---

## Architecture

```text
auth.log / firewall.csv / windows_events.csv
                    │
                    ▼
        ingest.py (Normalization)
     Unified 5-field UTC JSON schema
                    │
                    ▼
    triage.py (Scoring & Correlation)
  MITRE mapping • Noise filter • Allowlist
     Sliding-window incident grouping
                    │
                    ▼
      app.py (Streamlit Dashboard)
  KPIs • Attack chain • Privacy mode • Export
```

---

## Quick Start

### 1. Install dependencies
```bash
pip install -r requirements.txt
```

### 2. Run the dashboard
```bash
python -m streamlit run app.py
```
Open `http://localhost:8501` in your browser.

### 3. Run unit tests
```bash
python -m unittest discover -v
```

---

## Project Structure

```text
soc-triage/
├── app.py              # Streamlit dashboard UI
├── ingest.py           # Log parsers & unified schema normalizer
├── triage.py           # Risk scoring, MITRE rules, correlation, GDPR masking
├── test_triage.py      # Unit tests for ingestion, detection & privacy masking
├── requirements.txt    # Python dependencies
├── allowlist.json      # Persisted false-positive IP/rule suppressions
└── sample_logs/
    ├── auth.log
    ├── firewall.csv
    └── windows_events.csv
```

## Roadmap (Planned Enhancements)

- [ ] Load detection rules from external **YAML / Sigma** files
- [ ] Optional **AbuseIPDB** IP reputation enrichment (free tier API)
- [ ] Export detection rules to **Splunk SPL** / **Wazuh** formats
- [ ] Add `Dockerfile` for one-command deployment
- [ ] Add live/simulated streaming log ingestion
