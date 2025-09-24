# modules/subdomain.py
"""
Robust subdomain enumeration helper for Fortress.

Strategy (in order):
  1) Try 'amass enum -passive -d <domain>' if amass present
  2) Try 'subfinder -d <domain> -silent' if subfinder present
  3) Query crt.sh for certificate names (public, no API key)
  4) Try 'assetfinder --subs-only <domain>' if assetfinder present
  5) Optional DNS resolve filter (controlled by resolve=True)

Returns a dict:
  {
    "subdomains": [...],            # sorted unique list
    "sources": { "amass": N, ... }, # counts per source
    "attempts": [ {cmd, rc, stdout, stderr}, ... ],
    "message": "..."                # optional
  }
"""
from typing import List, Dict, Any
import subprocess
import shlex
import socket
import json
import time
import re

# optional import; requests used for crt.sh queries
try:
    import requests
except Exception:
    requests = None

CRT_SH_JSON_URL = "https://crt.sh/?q=%25.{domain}&output=json"

# helpers
def _run_cmd(cmd: List[str], timeout: int = 300) -> Dict[str, Any]:
    """Run a command, capture stdout/stderr/rc (safe)."""
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return {
            "cmd": " ".join(shlex.quote(x) for x in cmd),
            "rc": proc.returncode,
            "stdout": proc.stdout or "",
            "stderr": proc.stderr or "",
        }
    except subprocess.TimeoutExpired:
        return {"cmd": " ".join(shlex.quote(x) for x in cmd), "rc": None, "stdout": "", "stderr": "TimeoutExpired"}
    except FileNotFoundError:
        return {"cmd": " ".join(shlex.quote(x) for x in cmd), "rc": None, "stdout": "", "stderr": "NotFound"}
    except Exception as e:
        return {"cmd": " ".join(shlex.quote(x) for x in cmd), "rc": None, "stdout": "", "stderr": f"Exception: {e}"}

def _normalize_name(n: str) -> str:
    """Lowercase, strip wildcards and whitespace."""
    if not n: 
        return ""
    n = n.strip().lower()
    n = n.lstrip("*.")  # remove wildcard leading
    return n

def _unique_sorted(seq: List[str]) -> List[str]:
    seen = set()
    out = []
    for s in seq:
        if s and s not in seen:
            seen.add(s)
            out.append(s)
    out.sort()
    return out

def _resolve_hostname(hostname: str, timeout: float = 3.0) -> bool:
    """Return True if hostname resolves (simple socket.gethostbyname)."""
    try:
        socket.gethostbyname(hostname)
        return True
    except Exception:
        return False

# Source collectors
def _collect_amass(domain: str, timeout: int) -> (List[str], Dict[str, Any]):
    cmd = ["amass", "enum", "-passive", "-d", domain]
    res = _run_cmd(cmd, timeout=timeout)
    found = []
    out = (res.get("stdout") or "")
    # Amass prints discovered names, sometimes lines with IPs or comments; filter by domain
    for line in out.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        # often amass outputs 'sub.example.com'
        if domain in line:
            # amass may output CSV like "name,source,ip"
            # extract first token that looks like hostname
            token = line.split()[0].strip().strip(",")
            if domain in token:
                found.append(_normalize_name(token))
            else:
                # attempt to find something that contains domain
                m = re.search(r'([a-z0-9\.\-\*]+' + re.escape(domain) + r')', line, re.I)
                if m:
                    found.append(_normalize_name(m.group(1)))
    return found, res

def _collect_subfinder(domain: str, timeout: int) -> (List[str], Dict[str, Any]):
    cmd = ["subfinder", "-d", domain, "-silent"]
    res = _run_cmd(cmd, timeout=timeout)
    found = []
    out = (res.get("stdout") or "")
    for line in out.splitlines():
        n = _normalize_name(line)
        if domain in n:
            found.append(n)
    return found, res

def _collect_assetfinder(domain: str, timeout: int) -> (List[str], Dict[str, Any]):
    cmd = ["assetfinder", "--subs-only", domain]
    res = _run_cmd(cmd, timeout=timeout)
    found = []
    out = (res.get("stdout") or "")
    for line in out.splitlines():
        n = _normalize_name(line)
        if domain in n:
            found.append(n)
    return found, res

def _collect_crtsh(domain: str, timeout: int) -> (List[str], Dict[str, Any]):
    attempts = {"cmd": f"crt.sh JSON query for {domain}", "rc": None, "stdout": "", "stderr": ""}
    found = []
    if requests is None:
        attempts["stderr"] = "requests library not installed"
        return found, attempts
    try:
        url = CRT_SH_JSON_URL.format(domain=domain)
        r = requests.get(url, timeout=min(30, timeout))
        attempts["rc"] = r.status_code
        attempts["stdout"] = r.text[:4000]
        if r.status_code == 200:
            try:
                data = r.json()
            except Exception:
                # sometimes crt.sh returns no JSON or HTML; try to parse manually
                attempts["stderr"] = "crt.sh did not return valid JSON"
                return found, attempts
            # JSON records contain 'name_value' possibly with multiple lines
            for rec in data:
                nv = rec.get("name_value") or rec.get("common_name") or ""
                if not nv:
                    continue
                # name_value may include multiple names separated by \n
                for part in str(nv).splitlines():
                    part = part.strip()
                    if domain in part:
                        found.append(_normalize_name(part))
            return found, attempts
        else:
            attempts["stderr"] = f"HTTP {r.status_code}"
            return found, attempts
    except Exception as e:
        attempts["stderr"] = f"Exception: {e}"
        return found, attempts

# Public API
def amass_scan(domain: str, fast: bool = True, resolve: bool = False, timeout: int = 120) -> Dict[str, Any]:
    """
    High-level subdomain enumeration.
      domain: target domain (example.com)
      fast: if True, prefer passive/light methods; if False, try more tools/brute methods
      resolve: if True, attempt DNS resolution and only return resolving hosts (slow)
      timeout: per-tool timeout in seconds

    Returns dict:
      {
        "subdomains": [...],
        "sources": {"amass": N, "crtsh": M, ...},
        "attempts": [ ... ],
        "message": "..."
      }
    """
    start_ts = time.time()
    attempts = []
    gathered = []
    sources_count = {}

    # 1) Amass passive
    amass_found, amass_attempt = _collect_amass(domain, timeout=timeout)
    attempts.append(amass_attempt)
    if amass_found:
        gathered.extend(amass_found)
        sources_count["amass"] = len(amass_found)

    # 2) Subfinder (fast, good)
    subf_found, subf_attempt = _collect_subfinder(domain, timeout=timeout)
    attempts.append(subf_attempt)
    if subf_found:
        gathered.extend(subf_found)
        sources_count["subfinder"] = len(subf_found)

    # 3) crt.sh (always try — low cost, often very effective)
    crt_found, crt_attempt = _collect_crtsh(domain, timeout=timeout)
    attempts.append(crt_attempt)
    if crt_found:
        gathered.extend(crt_found)
        sources_count["crtsh"] = len(crt_found)

    # 4) assetfinder (if allowed and fast is False could be skipped)
    asset_found, asset_attempt = _collect_assetfinder(domain, timeout=timeout)
    attempts.append(asset_attempt)
    if asset_found:
        gathered.extend(asset_found)
        sources_count["assetfinder"] = len(asset_found)

    # Optionally more collectors could be added here (censys, securitytrails, etc.)

    # dedupe & normalize
    gathered = [_normalize_name(x) for x in gathered if x]
    unique = _unique_sorted(gathered)

    # optional resolve filter
    resolved = []
    if resolve and unique:
        for h in unique:
            if _resolve_hostname(h):
                resolved.append(h)
        unique = resolved

    total_time = time.time() - start_ts
    if not unique:
        return {
            "subdomains": [],
            "sources": sources_count,
            "attempts": attempts,
            "message": "No subdomains discovered (try running with more permissions/API keys or use -fast False).",
            "elapsed": total_time
        }

    return {
        "subdomains": unique,
        "sources": sources_count,
        "attempts": attempts,
        "elapsed": total_time
    }

# convenience alias for existing code
def run_amass(domain: str, fast: bool = True, resolve: bool = False, timeout: int = 120) -> Dict[str, Any]:
    return amass_scan(domain, fast=fast, resolve=resolve, timeout=timeout)
