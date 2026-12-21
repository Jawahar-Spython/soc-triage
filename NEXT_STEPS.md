# Handoff Guide — Continue on Your Laptop

Use this file to pick up right where we left off on the college lab PC.

## 1. Run on Your Laptop (CMD)
Copy the whole `soc-triage` folder to your laptop, then run:
```cmd
cd path\to\soc-triage
pip install -r requirements.txt
python -m unittest discover -v
python -m streamlit run app.py
```

If you open Antigravity CLI (`agy`) inside `soc-triage`, paste:
> `Read README.md and NEXT_STEPS.md and help me continue upgrading this project for my MS Cybersecurity & Germany Werkstudent portfolio.`

## 2. How to Safely Put This on GitHub
- **Never share your GitHub password** in chat or leave tokens on a shared college PC.
- **From college PC:** Open GitHub in your browser → Create new repo `soc-triage` → Click **Add file → Upload files** → Upload the files (skip `__pycache__`) → **Sign out** of GitHub & Google before leaving.
- **From your own laptop (better):** Use `git init`, `git add .`, `git commit -m "Initial SOC triage dashboard"`, and push using `gh auth login` or a Personal Access Token (PAT).

## 3. What Was Completed Today
- Fixed deprecated Streamlit `use_container_width` calls (`width="stretch"`).
- Added **Log File Upload** (`.log` / `.csv` / `.txt`) in the sidebar.
- Added **Reset Allowlist** button so you never get stuck at 0 alerts.
- Added **3 new MITRE ATT&CK rules**:
  - `NETWORK_SCAN` (`T1046` Discovery)
  - `PRIV_ESC` (`T1548` Privilege Escalation)
  - `EXFIL_SUSPECT` (`T1041` Exfiltration)
- Added **Detection Rules** tab in the dashboard.
- Added **GDPR / DSGVO Privacy Mode** toggle (masks IPs & usernames in views and exports, while keeping allowlist actions accurate).
- Added `README.md` and `test_triage.py`.

## 4. Next Best Upgrades (Free)
1. **Screenshots:** Run the dashboard, take 2–3 screenshots, put them in `screenshots/`, and link them in `README.md`.
2. **YAML / Sigma Rules:** Move `RULE_DEFINITIONS` into YAML files.
3. **Threat Intel:** Integrate the free **AbuseIPDB** API (1,000 checks/day) for attacker IP reputation.
4. **Docker:** Add a `Dockerfile` so anyone can run `docker build` & `docker run`.
5. **SPL Converter:** Add a script that translates rules to basic Splunk SPL queries.

## 5. Free Learning Plan (6th Sem -> MS Cybersecurity & Germany Werkstudent)
- **Networking & Security+ basics:** Professor Messer (YouTube) + Cisco NetAcad
- **Linux CLI:** OverTheWire Bandit
- **Real SIEM (Free):** Splunk Free / Training, Wazuh (open-source), Microsoft Learn (Sentinel / SC-200)
- **Hands-on SOC Labs:** TryHackMe (free rooms), LetsDefend (free tier), BTLO, CyberDefenders
- **German Language (Free):** DW Learn German (*Nicos Weg* A1–B1), VHS Lernportal, Easy German (YouTube)
