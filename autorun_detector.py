import winreg
import os
import json
import logging
from datetime import datetime
from pathlib import Path

log = logging.getLogger(__name__)

# ── All known autorun / persistence key paths ──────────────────────────────────
AUTORUN_PATHS = [
    # HKCU — current user
    r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run",
    r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\RunOnceEx",
    r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\RunServices",
    r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce",
    # HKLM — all users / machine-wide
    r"HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run",
    r"HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    r"HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\RunOnceEx",
    r"HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\RunServices",
    r"HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce",
    # Winlogon shell hijack
    r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
    r"HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
    # Explorer load / run
    r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SharedTaskScheduler",
    r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellExecuteHooks",
    r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved",
    # AppInit_DLLs (loaded by every user-mode process)
    r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",
    r"HKEY_LOCAL_MACHINE\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Windows",
    # Image File Execution Options (debugger redirect)
    r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
]

# Values inside Winlogon that are autorun-relevant
WINLOGON_WATCH = {"Shell", "Userinit", "Taskman"}

# Known-good default values (partial) – extend as needed
KNOWN_GOOD = {
    "Shell":    "explorer.exe",
    "Userinit": r"C:\Windows\system32\userinit.exe,",
}

HIVE_MAP = {
    "HKEY_LOCAL_MACHINE": winreg.HKEY_LOCAL_MACHINE,
    "HKEY_CURRENT_USER":  winreg.HKEY_CURRENT_USER,
    "HKEY_CLASSES_ROOT":  winreg.HKEY_CLASSES_ROOT,
    "HKEY_USERS":         winreg.HKEY_USERS,
}


def _open_key(full_path: str):
    parts     = full_path.split("\\", 1)
    hive      = HIVE_MAP[parts[0]]
    subkey    = parts[1] if len(parts) > 1 else ""
    return winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ)


def _is_suspicious_path(exe_path: str) -> bool:
    """Flag executables in temp/user-writable locations."""
    suspicious_dirs = [
        os.environ.get("TEMP", ""),
        os.environ.get("TMP", ""),
        os.path.join(os.environ.get("APPDATA", ""), ""),
        os.path.join(os.environ.get("LOCALAPPDATA", ""), ""),
        r"C:\Users\Public",
        r"C:\ProgramData",
    ]
    path_lower = exe_path.lower()
    for d in suspicious_dirs:
        if d and d.lower() in path_lower:
            return True
    # Hidden extension tricks: "document.pdf.exe"
    name = os.path.basename(exe_path).lower()
    if name.count(".") > 1 and name.endswith(".exe"):
        return True
    return False


def scan_autoruns() -> list[dict]:

    results = []
    ts = datetime.now().isoformat()

    for key_path in AUTORUN_PATHS:
        try:
            with _open_key(key_path) as key:
                i = 0
                while True:
                    try:
                        name, data, reg_type = winreg.EnumValue(key, i)
                        i += 1
                    except OSError:
                        break

                    # For Winlogon, only watch specific values
                    if "Winlogon" in key_path and name not in WINLOGON_WATCH:
                        continue

                    # Check against known-good defaults
                    known = KNOWN_GOOD.get(name, "")
                    is_modified = bool(known and data.lower() != known.lower())
                    is_susp_path = _is_suspicious_path(str(data))
                    is_appinit = "AppInit_DLLs" in name and str(data).strip()

                    suspicious = is_modified or is_susp_path or is_appinit
                    reason = []
                    if is_modified:
                        reason.append(f"deviates from default ({known!r})")
                    if is_susp_path:
                        reason.append("executable in writable/temp directory")
                    if is_appinit:
                        reason.append("AppInit_DLLs loaded globally")

                    entry = {
                        "timestamp":    ts,
                        "key_path":     key_path,
                        "value_name":   name,
                        "value_data":   str(data),
                        "reg_type":     reg_type,
                        "suspicious":   suspicious,
                        "reason":       "; ".join(reason) if reason else "none",
                    }
                    results.append(entry)

                    if suspicious:
                        log.warning(
                            "[AUTORUN][SUSPICIOUS] key=%s | value=%s | data=%s | reason=%s",
                            key_path, name, data, entry["reason"],
                        )
                    else:
                        log.info(
                            "[AUTORUN] key=%s | value=%s | data=%s",
                            key_path, name, data,
                        )

        except FileNotFoundError:
            pass
        except PermissionError:
            log.debug("Permission denied: %s", key_path)
        except Exception as exc:
            log.debug("Error scanning %s: %s", key_path, exc)

    log.info("Autorun scan complete. %d entries found (%d suspicious).",
             len(results), sum(1 for r in results if r["suspicious"]))
    return results


def save_autorun_report(results: list[dict], output_dir: Path = Path("logs")):
    output_dir.mkdir(parents=True, exist_ok=True)
    out = output_dir / "autorun_scan.json"
    with open(out, "w") as f:
        json.dump(results, f, indent=2)
    log.info("Autorun report saved → %s", out)
    return out


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s [%(levelname)s] %(message)s")
    results = scan_autoruns()
    save_autorun_report(results)
    print(f"\nTotal entries: {len(results)}")
    print(f"Suspicious:    {sum(1 for r in results if r['suspicious'])}")
