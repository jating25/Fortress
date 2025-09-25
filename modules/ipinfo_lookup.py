# modules/ipinfo_lookup.py
import requests

__all__ = ["ipinfo_lookup"]

def ipinfo_lookup(target):
    """
    Simple IP lookup using ipinfo.io free API.
    Returns a dict with similar structure to shodan_lookup for consistency.
    """
    result = {
        "ip": target,
        "org": None,
        "os": None,
        "open_ports": [],
        "hostnames": [],
        "asn": None,
        "isp": None,
        "country": None,
        "city": None,
        "region": None,
        "latitude": None,
        "longitude": None,
        "raw": {}
    }

    try:
        resp = requests.get(f"https://ipinfo.io/{target}/json", timeout=5)
        if resp.status_code == 200:
            data = resp.json()
            result.update({
                "ip": data.get("ip", target),
                "org": data.get("org"),
                "asn": data.get("org"),
                "isp": data.get("org"),
                "country": data.get("country"),
                "city": data.get("city"),
                "region": data.get("region"),
            })
            loc = data.get("loc")
            if loc:
                try:
                    lat, lon = loc.split(",")
                    result["latitude"] = float(lat)
                    result["longitude"] = float(lon)
                except Exception:
                    pass
            result["raw"] = data
        else:
            result["error"] = f"HTTP {resp.status_code}"
    except Exception as e:
        result["error"] = str(e)

    return result

