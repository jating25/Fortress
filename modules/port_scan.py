# modules/port_scan.py
import nmap
from colorama import Fore, Style

def nmap_scan(target, aggressive=False):
    """
    Run Nmap scan on target.
    Returns structured dictionary with host -> proto -> port -> info.
    """
    scanner = nmap.PortScanner()
    try:
        if aggressive:
            args = "-A -T4"
        else:
            args = "-sV"
        scanner.scan(hosts=target, arguments=args)
    except Exception as e:
        return {"error": str(e)}

    result = {}
    for host in scanner.all_hosts():
        result[host] = {}
        for proto in scanner[host].all_protocols():
            result[host][proto] = {}
            for port in scanner[host][proto].keys():
                port_info = scanner[host][proto][port]
                result[host][proto][str(port)] = {
                    "state": port_info.get("state", ""),
                    "service": port_info.get("name", ""),
                    "version": port_info.get("version", "")
                }
    return result

def print_nmap_summary(nmap_data):
    if not nmap_data:
        print("[Nmap] No data.")
        return
    for host, proto_dict in nmap_data.items():
        print(f"[Nmap] Host: {host}")
        for proto, ports in proto_dict.items():
            print(f"  Protocol: {proto}")
            for port, info in sorted(ports.items(), key=lambda kv:int(kv[0])):
                state = info.get("state","")
                service = info.get("service","")
                version = info.get("version","")
                version_text = f" ({version})" if version else ""
                print(f"    - {port}/{proto}: {state} — {service}{version_text}")
                if proto.lower()=="tcp" and int(port)==21 and state.lower()=="open" and version:
                    print(f"      {Fore.YELLOW}[FTP Banner]{Style.RESET_ALL} {version}")
