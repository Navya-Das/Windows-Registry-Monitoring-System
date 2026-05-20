import winreg
import time
import json
import hashlib
import os
import logging
from datetime import datetime
from pathlib import Path

# -- Paths ---------------------------------------------------------------------
BASE_DIR      = Path(__file__).parent
BASELINE_FILE = BASE_DIR / "baseline.json"
LOG_FILE      = BASE_DIR / "logs" / "registry_changes.log"
CONFIG_FILE   = BASE_DIR / "registry_keys.json"

LOG_FILE.parent.mkdir(parents=True, exist_ok=True)

# -- Logging setup -------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(LOG_FILE),
        logging.StreamHandler(),
    ],
)
log = logging.getLogger(__name__)

# -- Registry root map ---------------------------------------------------------
HIVE_MAP = {
    "HKEY_LOCAL_MACHINE": winreg.HKEY_LOCAL_MACHINE,
    "HKLM":               winreg.HKEY_LOCAL_MACHINE,
    "HKEY_CURRENT_USER":  winreg.HKEY_CURRENT_USER,
    "HKCU":               winreg.HKEY_CURRENT_USER,
    "HKEY_CLASSES_ROOT":  winreg.HKEY_CLASSES_ROOT,
    "HKCR":               winreg.HKEY_CLASSES_ROOT,
    "HKEY_USERS":         winreg.HKEY_USERS,
    "HKU":                winreg.HKEY_USERS,
}

# -- Default monitored keys ----------------------------------------------------
DEFAULT_KEYS = [
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
    r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunServices",
    r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender",
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
    r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy",
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
    r"HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",
    r"HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Windows",
    r"HKLM\SYSTEM\CurrentControlSet\Services",
    r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
]


def load_config() -> list:
    
    if CONFIG_FILE.exists():
        with open(CONFIG_FILE) as f:
            data = json.load(f)
        keys = data.get("monitored_keys", [])
        log.info("Loaded %d keys from config.", len(keys))
        return keys
    log.warning("Config not found. Using built-in default key list.")
    return DEFAULT_KEYS


def parse_key_path(full_path: str):
   
    parts     = full_path.split("\\", 1)
    hive_name = parts[0].upper()
    subkey    = parts[1] if len(parts) > 1 else ""
    hive      = HIVE_MAP.get(hive_name)
    if hive is None:
        raise ValueError("Unknown hive: " + hive_name)
    return hive, subkey


def read_key_values(full_path: str) -> dict:
    
    try:
        hive, subkey = parse_key_path(full_path)
        values = {}
        with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as key:
            i = 0
            while True:
                try:
                    name, data, reg_type = winreg.EnumValue(key, i)
                    values[name] = {"data": str(data), "type": reg_type}
                    i += 1
                except OSError:
                    break
        return values
    except FileNotFoundError:
        return {}
    except PermissionError:
        log.debug("Permission denied: %s", full_path)
        return {}
    except Exception as exc:
        log.debug("Error reading %s: %s", full_path, exc)
        return {}


def hash_key_state(values: dict) -> str:
    
    raw = json.dumps(values, sort_keys=True).encode()
    return hashlib.sha256(raw).hexdigest()


# -- Baseline ------------------------------------------------------------------

def capture_baseline(key_paths: list) -> dict:
    
    baseline = {}
    for path in key_paths:
        values = read_key_values(path)
        baseline[path] = {
            "values":    values,
            "hash":      hash_key_state(values),
            "timestamp": datetime.now().isoformat(),
        }
    with open(BASELINE_FILE, "w") as f:
        json.dump(baseline, f, indent=2)
    log.info("Baseline saved -> %s (%d keys).", BASELINE_FILE, len(baseline))
    return baseline


def load_baseline() -> dict:
    """Load baseline from disk. Returns empty dict if not found."""
    if not BASELINE_FILE.exists():
        return {}
    with open(BASELINE_FILE) as f:
        return json.load(f)


# -- Change detection ----------------------------------------------------------

def detect_changes(old: dict, new: dict) -> list:
    
    changes = []

    for name in new:
        if name not in old:
            changes.append({
                "change_type": "ADDED",
                "value_name":  name,
                "old_data":    None,
                "new_data":    new[name]["data"],
            })

    for name in old:
        if name not in new:
            changes.append({
                "change_type": "DELETED",
                "value_name":  name,
                "old_data":    old[name]["data"],
                "new_data":    None,
            })

    for name in old:
        if name in new and old[name]["data"] != new[name]["data"]:
            changes.append({
                "change_type": "MODIFIED",
                "value_name":  name,
                "old_data":    old[name]["data"],
                "new_data":    new[name]["data"],
            })

    return changes


# -- Severity classifier -------------------------------------------------------

def classify_severity(key_path: str, change: dict) -> str:
   
    high_keywords = [
        "Defender", "Winlogon", "Image File Execution",
        "AppInit", "Lsa", "CurrentVersion\\Run",
        "FirewallPolicy", "EnableLUA",
    ]
    for kw in high_keywords:
        if kw.lower() in key_path.lower():
            return "HIGH"
    if change["change_type"] == "ADDED":
        return "MEDIUM"
    return "LOW"


# -- Main monitoring loop ------------------------------------------------------

def monitor(interval_seconds: int = 30, iterations: int = 0):
    """
    Poll monitored keys every interval_seconds.
    If iterations == 0, runs indefinitely until Ctrl+C.
    """
    key_paths = load_config()
    baseline  = load_baseline()

    if not baseline:
        log.warning("No baseline found. Capturing now ...")
        baseline = capture_baseline(key_paths)

    log.info("Monitoring %d keys. Poll interval: %ds. Press Ctrl+C to stop.",
             len(key_paths), interval_seconds)

    previous   = {p: baseline.get(p, {}).get("values", {}) for p in key_paths}
    all_events = []
    run_count  = 0

    try:
        while True:
            run_count += 1
            log.info("Poll cycle %d of %s ...",
                     run_count,
                     str(iterations) if iterations else "inf")

            current = {}
            for path in key_paths:
                current[path] = read_key_values(path)

            for path in key_paths:
                old_vals = previous.get(path, {})
                new_vals = current[path]
                changes  = detect_changes(old_vals, new_vals)

                if changes:
                    for ch in changes:
                        ts    = datetime.now().isoformat()
                        event = {
                            "timestamp": ts,
                            "key_path":  path,
                            **ch,
                        }
                        all_events.append(event)
                        alert_level = classify_severity(path, ch)
                        log.warning(
                            "[%s] %s | key=%s | value=%s | old=%s | new=%s",
                            alert_level,
                            ch["change_type"],
                            path,
                            ch["value_name"],
                            ch["old_data"],
                            ch["new_data"],
                        )

                if path in baseline:
                    current_hash = hash_key_state(new_vals)
                    if current_hash != baseline[path]["hash"]:
                        log.warning(
                            "[INTEGRITY FAIL] %s has drifted from baseline.",
                            path,
                        )

            previous = current

            if iterations and run_count >= iterations:
                log.info("Completed %d cycles. Stopping.", run_count)
                break

            log.info("Sleeping %ds before next poll ...", interval_seconds)
            time.sleep(interval_seconds)

    except KeyboardInterrupt:
        log.info("Monitor stopped by user.")

    return all_events


# -- Entry point ---------------------------------------------------------------

if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Windows Registry Monitor")
    parser.add_argument("--baseline", action="store_true",
                        help="Capture a fresh baseline and exit")
    parser.add_argument("--interval", type=int, default=30,
                        help="Poll interval in seconds (default: 30)")
    parser.add_argument("--iterations", type=int, default=0,
                        help="Number of poll cycles (0 = infinite)")
    args = parser.parse_args()

    if args.baseline:
        keys = load_config()
        capture_baseline(keys)
    else:
        events = monitor(args.interval, args.iterations)
        if events:
            from report_generator import generate_report
            generate_report(events)