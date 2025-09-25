# modules/osint.py
import os
import shodan

# Optional dependency for fallback geo lookup
try:
    import requests
except Exception:
    requests = None

from colorama import init, Fore, Style
init(autoreset=True)

# ===== Paste your API key here =====
HARDCODED_SHODAN_KEY = ""

__all__ = ["get_shodan_key", "shodan_lookup"]

def get_shodan_key():
    """
    Return the Shodan API key from the environment variable SHODAN_API_KEY.
    Returns None if not set.
    """
    key = os.getenv("SHODAN_API_KEY")
    if key:
        return key.strip()
    return None

def _query_ipinfo(ip):
    """
    Lightweight fallback to ipinfo.io for basic geo info.
    Returns dict with possible keys: country, city, region, loc (lat,lon as string).
    Requires 'requests' package; returns empty dict if requests not available or on failure.
    """
    if not requests:
        return {}
    try:
        resp = requests.get(f"https://ipinfo.io/{ip}/json", timeout=5)
        if resp.status_code == 200:
            j = resp.json()
            return {
                "country": j.get("country"),
                "city": j.get("city"),
                "region": j.get("region"),
                "loc": j.get("loc")
            }
    except Exception:
        pass
    return {}

def shodan_lookup(target, api_key=None, use_fallback=True):
    """
    Query Shodan for `target` (IP or domain) and return a normalized dict.
    """
    # ===== Integrate API key =====
    key = api_key or get_shodan_key() or HARDCODED_SHODAN_KEY
    if not key:
        raise ValueError("Shodan API key not set. Set SHODAN_API_KEY env var, pass api_key, or use HARDCODED_SHODAN_KEY.")

    api = shodan.Shodan(key)
    info = api.host(target)  # may raise shodan.APIError

    # Pull primary values from Shodan response
    ip = info.get("ip_str")
    org = info.get("org")
    os_name = info.get("os")
    ports = info.get("ports", []) or []
    hostnames = info.get("hostnames", []) or []
    asn = info.get("asn") or info.get("org")  # fallback
    isp = info.get("isp")

    country = info.get("country_name") or info.get("country")
    city = info.get("city")
    region = info.get("region_code") or info.get("region")
    latitude = info.get("latitude")
    longitude = info.get("longitude")

    if use_fallback and (not country or not (latitude and longitude)):
        fb = _query_ipinfo(ip or target)
        if fb:
            country = country or fb.get("country")
            city = city or fb.get("city")
            region = region or fb.get("region")
            loc = fb.get("loc")
            if loc and not (latitude and longitude):
                try:
                    lat, lon = loc.split(",")
                    latitude = latitude or float(lat)
                    longitude = longitude or float(lon)
                except Exception:
                    pass

    return {
        "ip": ip,
        "org": org,
        "os": os_name,
        "open_ports": ports,
        "hostnames": hostnames,
        "asn": asn,
        "isp": isp,
        "country": country,
        "city": city,
        "region": region,
        "latitude": latitude,
        "longitude": longitude,
        "raw": info
    }

# CLI test when running the module directly
if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Test modules.osint.shodan_lookup")
    parser.add_argument("target", help="IP or domain to lookup")
    parser.add_argument("--key", help="Shodan API key (optional)")
    args = parser.parse_args()

    try:
        res = shodan_lookup(args.target, api_key=args.key)
        print(f"{Fore.GREEN}[+] Result for {args.target}{Style.RESET_ALL}")
        print(f"IP: {res.get('ip')}")
        print(f"Org: {res.get('org')}")
        print(f"ASN: {res.get('asn')}")
        print(f"ISP: {res.get('isp')}")
        print(f"Country: {res.get('country')}")
        print(f"City/Region: {res.get('city')}/{res.get('region')}")
        print(f"Coords: {res.get('latitude')}, {res.get('longitude')}")
        print(f"Open ports ({len(res.get('open_ports', []))}): {res.get('open_ports')}")
        print(f"Hostnames (top 5): {res.get('hostnames')[:5]}")
    except Exception as e:
        print(f"{Fore.RED}[!] Error: {e}{Style.RESET_ALL}")

