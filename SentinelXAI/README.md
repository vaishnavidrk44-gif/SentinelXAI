# SentinelX AI
A futuristic local-first cybersecurity triage dashboard for suspicious URLs, SMS/chat messages and email content.

## Features
- Explainable heuristic risk scoring (0–100)
- URL checks: raw IP hosts, shorteners, punycode, deep subdomains, uncommon TLDs, HTTP and account-themed paths
- Message checks: urgency, account pressure, credential references, payment pressure, unexpected rewards and remote access
- SQLite scan history and CSV export
- IOC extraction for URLs, IPv4 addresses and email addresses
- Futuristic dark Streamlit dashboard

## Windows PowerShell setup
```powershell
py -3.11 -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
python -m streamlit run app.py
```
If activation is blocked:
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.venv\Scripts\Activate.ps1
```
If Python 3.11 is unavailable, install it or replace `py -3.11` with `py`.

## Architecture
Streamlit UI → input confirmation → detector.py heuristic engine → explainable findings → database.py / SQLite → dashboard and exports.

## Limitations
Educational defensive prototype, not production antivirus. It does not visit URLs, execute files, inspect attachments, query live threat feeds or use a trained ML model. False positives and false negatives are possible. LOW is not proof of safety. Never paste passwords, OTPs, private or confidential data.
