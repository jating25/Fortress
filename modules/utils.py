# modules/utils.py
import os, json
from colorama import Fore, Style, init

init(autoreset=True)

BANNER = f"""
{Fore.CYAN}███████╗ ██████╗ ██████╗ ███████╗███████╗███████╗
██╔════╝██╔═══██╗██╔══██╗██╔════╝██╔════╝██╔════╝
█████╗  ██║   ██║██████╔╝█████╗  █████╗  █████╗  
██╔══╝  ██║   ██║██╔═══╝ ██╔══╝  ██╔══╝  ██╔══╝  
███████╗╚██████╔╝██║     ███████╗███████╗███████╗
╚══════╝ ╚═════╝ ╚═╝     ╚══════╝╚══════╝╚══════╝
{Fore.YELLOW}Fortress v1.0 | Author: Jatin Garg{Style.RESET_ALL}
"""

# -------------------- File Utilities --------------------
def save_report(report, filepath):
    os.makedirs(os.path.dirname(filepath), exist_ok=True)
    try:
        with open(filepath, "w") as f:
            json.dump(report, f, indent=4)
        print(f"{Fore.GREEN}[*] Report saved to {filepath}")
    except Exception as e:
        print(f"{Fore.RED}[!] Failed to save {filepath}: {e}")

def format_target_name(target):
    return target.replace(".", "_").replace(":", "_")

# -------------------- CLI Printers --------------------
def print_nmap_summary(nmap_data):
    if not nmap_data:
        print(f"{Fore.YELLOW}[Nmap] No data.")
        return
    for host, proto_dict in nmap_data.items():
        print(f"{Fore.CYAN}[Nmap] Host: {host}")
        for proto, ports in proto_dict.items():
            print(f"  Protocol: {proto}")
            try:
                items = sorted(ports.items(), key=lambda kv: int(kv[0]))
            except:
                items = ports.items()
            for port, info in items:
                state = info.get("state","")
                service = info.get("service","")
                version = info.get("version","")
                version_text = f" ({version})" if version else ""
                print(f"    - {port}/{proto}: {state} — {service}{version_text}")
                if proto.lower()=="tcp" and int(port)==21 and state.lower()=="open" and version:
                    print(f"      {Fore.YELLOW}[FTP Banner]{Style.RESET_ALL} {version}")

def print_nikto_summary(nikto_data):
    if not nikto_data:
        print(f"{Fore.YELLOW}[Nikto] No data.")
        return

    if "error" in nikto_data:
        print(f"{Fore.RED}[!] Nikto scan error: {nikto_data['error']}{Style.RESET_ALL}")
        if "raw" in nikto_data:
            print(f"{Fore.CYAN}[Nikto] CLI output (partial):\n{nikto_data['raw'][:2000]}{Style.RESET_ALL}")
        return

    vulns = nikto_data.get("vulnerabilities")
    raw_output = nikto_data.get("raw_output")

    if vulns:
        print(f"{Fore.CYAN}[Nikto] Vulnerabilities found: {len(vulns)} (showing up to 10){Style.RESET_ALL}")
        for v in vulns[:10]:
            path = v.get("path") or v.get("uri") or ""
            msg = v.get("msg") or v.get("description") or ""
            print(f"  - {Fore.RED}{path}{Style.RESET_ALL} : {msg}")
    elif raw_output:
        print(f"{Fore.CYAN}[Nikto] CLI output preview (first 20 lines):{Style.RESET_ALL}")
        for i, line in enumerate(raw_output.splitlines()):
            if i >= 20: break
            print(f"  {line}")
    else:
        print(f"{Fore.CYAN}[Nikto] Raw output unavailable or truncated.{Style.RESET_ALL}")

def print_shodan_summary(shodan_data):
    if not shodan_data:
        print(f"{Fore.YELLOW}[Shodan/IPInfo] No data.")
        return

    if "error" in shodan_data:
        print(f"{Fore.RED}[!] Shodan/IPInfo error: {shodan_data['error']}{Style.RESET_ALL}")
        return

    ip = shodan_data.get("ip", "(unknown)")
    org = shodan_data.get("org", shodan_data.get("organization", "Unknown"))
    os_ = shodan_data.get("os", "Unknown")
    ports = shodan_data.get("open_ports", shodan_data.get("ports", []))
    hostnames = shodan_data.get("hostnames", [])
    asn = shodan_data.get("asn") or "N/A"
    isp = shodan_data.get("isp") or "N/A"
    country = shodan_data.get("country") or "N/A"
    city = shodan_data.get("city") or ""
    region = shodan_data.get("region") or ""

    print(f"{Fore.CYAN}[Shodan/IPInfo] Target Summary{Style.RESET_ALL}")
    print(f"  {Fore.YELLOW}IP:{Style.RESET_ALL} {ip}")
    print(f"  {Fore.YELLOW}Org:{Style.RESET_ALL} {org}")
    print(f"  {Fore.YELLOW}ASN:{Style.RESET_ALL} {asn}")
    print(f"  {Fore.YELLOW}ISP:{Style.RESET_ALL} {isp}")
    print(f"  {Fore.YELLOW}Country:{Style.RESET_ALL} {country}")
    print(f"  {Fore.YELLOW}City/Region:{Style.RESET_ALL} {city}/{region}")
    print(f"  {Fore.YELLOW}OS:{Style.RESET_ALL} {os_}")
    print(f"  {Fore.YELLOW}Open Ports ({len(ports)}):{Style.RESET_ALL} {ports}")
    if hostnames:
        print(f"  {Fore.YELLOW}Hostnames (top 5):{Style.RESET_ALL} {hostnames[:5]}{'...' if len(hostnames)>5 else ''}")

def print_amass_summary(amass_data):
    subs = amass_data.get("subdomains") if isinstance(amass_data, dict) else []
    msg = amass_data.get("message") if isinstance(amass_data, dict) else ""
    if subs:
        print(f"{Fore.CYAN}[Amass] Found {len(subs)} subdomains (showing up to 20):{Style.RESET_ALL}")
        for s in subs[:20]:
            print(f"  - {s}")
        if len(subs) > 20:
            print(f"  ... and {len(subs)-20} more")
    elif msg:
        print(f"{Fore.YELLOW}[Amass] {msg}")
    else:
        print(f"{Fore.YELLOW}[Amass] No subdomains found.")

def print_dir_fuzz_summary(df_data):
    found = df_data.get("found", []) if df_data else []
    print(f"{Fore.CYAN}[DirFuzz] Found {len(found)} live paths (up to 50):{Style.RESET_ALL}")
    for i, p in enumerate(found[:50]):
        print(f"  {Fore.GREEN}{p}{Style.RESET_ALL}")
    if len(found) > 50:
        print(f"  ... and {len(found)-50} more paths")

