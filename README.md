# Fortress v1.0

![Fortress Banner](https://img.shields.io/badge/Fortress-v1.0-blue)

Fortress is a professional **Reconnaissance and Vulnerability Scanner** written in Python.  
It combines multiple OSINT, network, and web scanning tools into a single workflow for ethical hacking and penetration testing.

---

## Features

- **Nmap Port Scan**  
  TCP/UDP port enumeration with optional aggressive scanning.
  
- **Nikto Web Scan**  
  Automated web server scanning for vulnerabilities.

- **Shodan Lookup**  
  Gather information about hosts using the Shodan API.

- **IPInfo Lookup**  
  Free IP geolocation, ASN, ISP, and host information.

- **Amass Subdomain Enumeration**  
  Discover subdomains of a target domain.

- **Directory Fuzzing (DirFuzz)**  
  Identify hidden directories and endpoints on web servers.

- **Full Scan Mode**  
  Run all available modules at once for a comprehensive report.

---

## Installation

1. Clone the repository:

```bash
git clone https://github.com/jating25/Fortress.git
cd Fortress

```
2. Install dependencies:

```bash
pip install -r requirements.txt
```
3. Make sure external tools are installed for full functionality:

Nmap

Nikto

Amass

Python 3.10+ recommended

Usage
Single Module

Run a specific module against a target:
```bash
python3 scanner.py target.com --nmap
python3 scanner.py target.com --nikto
python3 scanner.py target.com --shodan
python3 scanner.py 8.8.8.8 --ipinfo
python3 scanner.py target.com --subdomain
python3 scanner.py target.com --dirfuzz

```

Full Scan

Run all modules at once:
```

```bash
python3 scanner.py target.com --full


```
Aggressive Nmap Scan

```bash
python3 scanner.py target.com --nmap --aggressive

```
Output

All reports are saved in the reports/<target_name>/ directory.

Each module generates a JSON report:

```bash

reports/target_com/
├─ target_com.nmap.json
├─ target_com.nikto.json
├─ target_com.shodan.json
├─ target_com.ipinfo.json
├─ target_com.amass.json
├─ target_com.dirfuzz.json
└─ fortress.json  (combined report for full scan)
```
Disclaimer

⚠️ Fortress is for authorized testing only.
Do not use this tool against targets you do not have explicit permission to scan.
Unauthorized scanning is illegal and unethical.

Author

Jatin Garg

LinkedIn: https://www.linkedin.com/in/jatin-garg-0795ab317

GitHub: https://github.com/jating25


