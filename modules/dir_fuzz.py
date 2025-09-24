# modules/dir_fuzz.py
import requests
from colorama import Fore, Style

def dir_fuzz_scan(target, wordlist="common_dirs.txt"):
    """
    Fuzz directories on target using a wordlist.
    Returns JSON of live paths.
    """
    found = []
    try:
        if not target.startswith("http"):
            target = "http://" + target
        with open(wordlist, "r") as f:
            paths = [line.strip() for line in f if line.strip()]
        for p in paths:
            url = target.rstrip("/") + "/" + p
            try:
                r = requests.get(url, timeout=5)
                if r.status_code < 400:
                    found.append(url)
                    print(f"{Fore.GREEN}[DirFuzz] Found: {url}{Style.RESET_ALL}")
            except requests.RequestException:
                continue
        return {"found": found}
    except FileNotFoundError:
        return {"error": f"Wordlist {wordlist} not found"}
    except Exception as e:
        return {"error": str(e)}

def print_dir_fuzz_summary(df_data):
    if not df_data:
        print("[DirFuzz] No data.")
        return
    if "error" in df_data:
        print(f"{Fore.RED}[!] DirFuzz error: {df_data['error']}{Style.RESET_ALL}")
        return
    found = df_data.get("found", [])
    print(f"{Fore.GREEN}[DirFuzz] Found {len(found)} paths (up to 50):{Style.RESET_ALL}")
    for p in found[:50]:
        print("  - " + p)
