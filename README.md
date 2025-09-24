# Fortress v1.0

![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)

Fortress is a **professional recon and vulnerability scanner** written in Python. It combines multiple tools and modules to perform a comprehensive security assessment of a target domain or IP. Perfect for ethical hackers, security researchers, and penetration testers.

---

## Features

- **Nmap port scanning** with optional aggressive mode
- **Nikto web scanning** for common vulnerabilities
- **Shodan lookup** for OSINT and exposed services
- **Subdomain enumeration** via Amass
- **Directory fuzzing** to discover hidden paths
- **Full scan option** to run all modules automatically
- **JSON reports** for each module for further analysis
- **CLI-friendly** output with color-coded summaries

---

## Installation

1. Clone the repository:
   ```bash
   git clone https://github.com/jating25/fortress.git
   cd fortress
```
2. Install dependencies:
```
pip3 install -r requirements.txt
```
3. Ensure external tools are installed for full functionality:

.Nmap:https://nmap.org/download.html
.Nikto:https://cirt.net/Nikto2
.Amass:https://github.com/OWASP/Amass

4. Usage:
```
python3 scanner.py <target> [options]

```
Options:
Flag	Description
--nmap	Run Nmap port scan
--nikto	Run Nikto web scan
--shodan	Run Shodan lookup
--subdomain	Run Amass subdomain enumeration
--dirfuzz	Run directory fuzzing
--aggressive	Use aggressive Nmap scan
--full	Run all modules automatically

Reports

All scan outputs are saved in the reports/<target> directory.

Each module generates a separate JSON file.

A combined fortress.json is generated when using the full scan.

License

This project is licensed under the MIT License. See LICENSE
 for details.

⚠ Important Notes

Only scan systems you have explicit permission to test. Unauthorized scanning is illegal.

Shodan lookup requires an API key (set in modules/osint.py).

Directory fuzzing uses the common_dirs.txt wordlist (included).


🤝 Contributing

Contributions, bug reports, and feature requests are welcome. Please submit a pull request or open an issue.

Author

Jatin Garg

LinkedIn: https://www.linkedin.com/in/jatin-garg-0795ab317
