# scanner.py
import argparse, os
from colorama import Fore, Style, init
init(autoreset=True)

from modules import port_scan, web_scan, osint, subdomain, dir_fuzz, utils
from modules import ipinfo_lookup

print(utils.BANNER)

def main():
    parser = argparse.ArgumentParser(
        description="Fortress v1.0 | Professional Recon + Vulnerability Scanner"
    )
    parser.add_argument("target", help="Target domain or IP")
    parser.add_argument("--nmap", action="store_true", help="Run Nmap port scan")
    parser.add_argument("--nikto", action="store_true", help="Run Nikto web scan")
    parser.add_argument("--shodan", action="store_true", help="Run Shodan lookup")
    parser.add_argument("--ipinfo", action="store_true", help="Run IPInfo free lookup")
    parser.add_argument("--subdomain", action="store_true", help="Run Amass subdomain scan")
    parser.add_argument("--aggressive", action="store_true", help="Run aggressive Nmap scan")
    parser.add_argument("--dirfuzz", action="store_true", help="Run directory fuzzing")
    parser.add_argument("--full", action="store_true", help="Run full scan (all modules)")

    args = parser.parse_args()
    target = args.target
    safe_name = utils.format_target_name(target)
    reports_dir = os.path.join("reports", safe_name)
    os.makedirs(reports_dir, exist_ok=True)

    combined_report = {"author": "Jatin Garg", "target": target, "modules": {}}

    modules_to_run = ["nmap", "nikto", "shodan", "ipinfo", "subdomain", "dirfuzz"] if args.full else [
        m for m in ["nmap","nikto","shodan","ipinfo","subdomain","dirfuzz"] if getattr(args, m)
    ]

    # ---------- Nmap ----------
    if "nmap" in modules_to_run:
        print(f"\n[+] Running Nmap on {target} (aggressive={args.aggressive})")
        try:
            nmap_res = port_scan.nmap_scan(target, aggressive=args.aggressive)
        except Exception as e:
            nmap_res = {"error": str(e)}
            print(f"{Fore.RED}[!] Nmap failed: {e}")
        utils.print_nmap_summary(nmap_res)
        filename = "nmap.json" if args.full else f"{safe_name}.nmap.json"
        utils.save_report(nmap_res, os.path.join(reports_dir, filename))
        combined_report["modules"]["nmap"] = nmap_res

    # ---------- Nikto ----------
    if "nikto" in modules_to_run:
        print(f"\n[+] Running Nikto on {target}")
        try:
            nikto_res = web_scan.nikto_scan(target)
        except Exception as e:
            nikto_res = {"error": str(e)}
            print(f"{Fore.RED}[!] Nikto failed: {e}")
        utils.print_nikto_summary(nikto_res)
        filename = "nikto.json" if args.full else f"{safe_name}.nikto.json"
        utils.save_report(nikto_res, os.path.join(reports_dir, filename))
        combined_report["modules"]["nikto"] = nikto_res

    # ---------- Shodan ----------
    if "shodan" in modules_to_run:
        print(f"\n[+] Running Shodan lookup for {target}")
        try:
            shodan_res = osint.shodan_lookup(target)
        except Exception as e:
            shodan_res = {"error": str(e)}
            print(f"{Fore.RED}[!] Shodan failed: {e}")
        utils.print_shodan_summary(shodan_res)
        filename = "shodan.json" if args.full else f"{safe_name}.shodan.json"
        utils.save_report(shodan_res, os.path.join(reports_dir, filename))
        combined_report["modules"]["shodan"] = shodan_res

    # ---------- IPInfo ----------
    if "ipinfo" in modules_to_run:
        print(f"\n[+] Running IPInfo lookup for {target}")
        try:
            ipinfo_res = ipinfo_lookup.ipinfo_lookup(target)
        except Exception as e:
            ipinfo_res = {"error": str(e)}
            print(f"{Fore.RED}[!] IPInfo lookup failed: {e}")
        utils.print_shodan_summary(ipinfo_res)
        filename = "ipinfo.json" if args.full else f"{safe_name}.ipinfo.json"
        utils.save_report(ipinfo_res, os.path.join(reports_dir, filename))
        combined_report["modules"]["ipinfo"] = ipinfo_res

    # ---------- Amass ----------
    if "subdomain" in modules_to_run:
        print(f"\n[+] Running Amass subdomain enumeration for {target}")
        try:
            amass_res = subdomain.amass_scan(target)
        except Exception as e:
            amass_res = {"error": str(e)}
            print(f"{Fore.RED}[!] Amass failed: {e}")
        utils.print_amass_summary(amass_res)
        filename = "amass.json" if args.full else f"{safe_name}.amass.json"
        utils.save_report(amass_res, os.path.join(reports_dir, filename))
        combined_report["modules"]["amass"] = amass_res

    # ---------- DirFuzz ----------
    if "dirfuzz" in modules_to_run:
        print(f"\n[+] Running directory fuzzing for {target}")
        try:
            df_res = dir_fuzz.dir_fuzz_scan(target, wordlist="common_dirs.txt")
        except Exception as e:
            df_res = {"error": str(e)}
            print(f"{Fore.RED}[!] DirFuzz failed: {e}")
        utils.print_dir_fuzz_summary(df_res)
        filename = "dirfuzz.json" if args.full else f"{safe_name}.dirfuzz.json"
        utils.save_report(df_res, os.path.join(reports_dir, filename))
        combined_report["modules"]["dirfuzz"] = df_res

    # ---------- Full Fortress Report ----------
    if args.full:
        fortress_file = os.path.join(reports_dir, "fortress.json")
        utils.save_report(combined_report, fortress_file)

    print(f"\n{Fore.GREEN}=== Scan complete ===")
    print(f"Reports saved to: {reports_dir}")
    print("Per-module JSON files:", ", ".join([f for f in os.listdir(reports_dir) if f.endswith(".json")]))
    print("Done.\n")

if __name__ == "__main__":
    main()

