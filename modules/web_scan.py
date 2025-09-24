# modules/web_scan.py
import subprocess
import shlex
from colorama import Fore, Style, init

init(autoreset=True)


def _run_nikto_command(cmd, timeout=600):
    """
    Run a nikto command safely and capture stdout+stderr.
    """
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return {
            "cmd": " ".join(shlex.quote(a) for a in cmd),
            "stdout": proc.stdout or "",
            "stderr": proc.stderr or "",
            "rc": proc.returncode,
        }
    except subprocess.TimeoutExpired:
        return {"cmd": " ".join(shlex.quote(a) for a in cmd),
                "stdout": "",
                "stderr": "TimeoutExpired",
                "rc": None}
    except FileNotFoundError:
        return {"cmd": " ".join(shlex.quote(a) for a in cmd),
                "stdout": "",
                "stderr": "Nikto not found in PATH",
                "rc": None}
    except Exception as e:
        return {"cmd": " ".join(shlex.quote(a) for a in cmd),
                "stdout": "",
                "stderr": f"Exception: {e}",
                "rc": None}


def nikto_scan(target, try_https=True, timeout=600):
    """
    Run Nikto scan against a target.
    Returns a dict with raw_output, attempts, and optional error.
    """
    attempts = []
    variants = []

    # Add schemes if not provided
    if target.startswith("http://") or target.startswith("https://"):
        variants.append(target)
    else:
        variants.append(f"http://{target}")
        if try_https:
            variants.append(f"https://{target}")

    for u in variants:
        cmd = ["nikto", "-host", u, "-nointeractive", "-maxtime", str(int(timeout))]
        res = _run_nikto_command(cmd, timeout=timeout)
        attempts.append(res)

        out = (res.get("stdout") or "").strip()
        if out and not out.lower().startswith("options:"):
            return {"raw_output": out, "attempts": attempts}

    # If no output worked
    return {
        "error": "Nikto produced no usable output.",
        "attempts": attempts,
        "raw_output": "\n".join(
            f"\n--- CMD: {a.get('cmd')} ---\n{a.get('stdout')}\n{a.get('stderr')}"
            for a in attempts
        ),
    }
