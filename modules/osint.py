
import shodan
from colorama import Fore, Style

SHODAN_API_KEY = "ihtaioCMxUeiaY81FsmcTLsbOmtwbapA"  # Replace with your key

def shodan_lookup(target):
    """
    Lookup IP or domain in Shodan.
    Returns JSON data.
    """
    try:
        api = shodan.Shodan(SHODAN_API_KEY)
        info = api.host(target)
        return {
            "ip": info.get("ip_str"),
            "org": info.get("org"),
            "os": info.get("os"),
            "open_ports": info.get("ports"),
            "hostnames": info.get("hostnames"),
            "raw": info
        }
    except shodan.APIError as e:
        return {"error": str(e)}
    except Exception as e:
        return {"error": str(e)}

def print_shodan_summary(shodan_data):
    if not shodan_data:
        print("[Shodan] No data.")
        return
    if "error" in shodan_data:
        print(f"{Fore.RED}[!] Shodan error: {shodan_data['error']}{Style.RESET_ALL}")
        return
    print(f"{Fore.GREEN}[Shodan] IP: {shodan_data.get('ip', '(unknown)')} | Org: {shodan_data.get('org', 'Unknown')} | OS: {shodan_data.get('os', 'Unknown')}{Style.RESET_ALL}")
    print(f"[Shodan] Open ports: {shodan_data.get('open_ports', [])}")
    hostnames = shodan_data.get("hostnames", [])
    if hostnames:
        print(f"[Shodan] Hostnames: {hostnames[:5]}{'...' if len(hostnames) > 5 else ''}")

