# modules/ipinfo_lookup.py
# modules/ipinfo_lookup.py
import os
import socket
import requests

IPINFO_BASE = "https://ipinfo.io"

def _resolve_to_ip(target):
    """
    If target is a domain, return its resolved IP.
    If target already looks like an IP, return it unchanged.
    """
    try:
        # quick check: if it already looks like an IPv4 address, return it
        parts = target.split(".")
        if len(parts) == 4 and all(0 <= int(p) < 256 for p in parts):
            return target
    except Exception:
        pass

    try:
        return socket.gethostbyname(target)
    except Exception:
        return None

def ipinfo_lookup(target, timeout=6):
    """
    Query ipinfo.io for `target` (IP or domain).
    Returns a dict with friendly fields or an 'error' key on failure.
    """
    token = os.getenv("IPINFO_TOKEN")  # optional
    ip = _resolve_to_ip(target) or target

    if ip is None:
        return {"error": f"DNS resolution failed for '{target}'", "raw": ""}

    url = f"{IPINFO_BASE}/{ip}/json"
    if token:
        url = f"{url}?token={token}"

    try:
        resp = requests.get(url, timeout=timeout)
    except requests.RequestException as e:
        return {"error": f"Network error when contacting IPInfo: {e}", "raw": ""}

    raw_text = resp.text or ""
    if resp.status_code == 200:
        try:
            j = resp.json()
        except Exception:
            return {"error": "IPInfo returned invalid JSON", "raw": raw_text}

        # normalize the fields your utils expects
        org = j.get("org")
        # org sometimes looks like "AS15169 Google LLC" — you may want to split ASN/org
        asn = None
        if org and org.startswith("AS"):
            # try to extract ASN
            parts = org.split()
            asn = parts[0] if parts else None

        loc = j.get("loc")  # "lat,lon"
        latitude = longitude = None
        if loc:
            try:
                latitude, longitude = map(float, loc.split(","))
            except Exception:
                pass

        return {
            "ip": j.get("ip") or ip,
            "org": org,
            "asn": asn,
            "isp": j.get("org"),
            "country": j.get("country"),
            "city": j.get("city"),
            "region": j.get("region"),
            "latitude": latitude,
            "longitude": longitude,
            "raw": j
        }

    elif resp.status_code == 404:
        # No data for this IP in IPInfo
        return {"error": "IPInfo returned 404 (no data for this IP)", "raw": raw_text}
    else:
        return {"error": f"IPInfo returned HTTP {resp.status_code}", "raw": raw_text}
