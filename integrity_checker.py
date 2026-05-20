import json
import logging
from datetime import datetime
from pathlib import Path

log = logging.getLogger(__name__)

BASE_DIR      = Path(__file__).parent
BASELINE_FILE = BASE_DIR / "baseline.json"


def load_baseline(path: Path = BASELINE_FILE) -> dict:
    if not path.exists():
        raise FileNotFoundError(
            f"Baseline not found: {path}\n"
            "Run:  python registry_monitor.py --baseline"
        )
    with open(path) as f:
        return json.load(f)


def read_current_state(key_paths: list[str]) -> dict:
    from registry_monitor import read_key_values
    return {p: read_key_values(p) for p in key_paths}


def compare_values(old: dict, new: dict) -> list[dict]:
    changes = []
    for name in new:
        if name not in old:
            changes.append({"type": "ADDED",    "name": name,
                             "old": None,         "new": new[name]["data"]})
        elif old[name]["data"] != new[name]["data"]:
            changes.append({"type": "MODIFIED",  "name": name,
                             "old": old[name]["data"], "new": new[name]["data"]})
    for name in old:
        if name not in new:
            changes.append({"type": "DELETED",   "name": name,
                             "old": old[name]["data"], "new": None})
    return changes


def run_integrity_check(baseline_path: Path = BASELINE_FILE) -> dict:
    baseline = load_baseline(baseline_path)
    key_paths = list(baseline.keys())
    current   = read_current_state(key_paths)

    ts = datetime.now().isoformat()
    report = {
        "timestamp":      ts,
        "total_keys":     len(key_paths),
        "clean_keys":     0,
        "modified_keys":  0,
        "results":        [],
    }

    for path in key_paths:
        old_vals   = baseline[path]["values"]
        new_vals   = current.get(path, {})
        changes    = compare_values(old_vals, new_vals)
        baseline_hash = baseline[path]["hash"]

        from registry_monitor import hash_key_state
        current_hash  = hash_key_state(new_vals)
        integrity_ok  = (baseline_hash == current_hash)

        entry = {
            "key_path":      path,
            "integrity_ok":  integrity_ok,
            "baseline_hash": baseline_hash,
            "current_hash":  current_hash,
            "changes":       changes,
        }
        report["results"].append(entry)

        if integrity_ok:
            report["clean_keys"] += 1
            log.info("[OK]   %s", path)
        else:
            report["modified_keys"] += 1
            log.warning("[FAIL] %s — %d change(s) detected", path, len(changes))
            for ch in changes:
                log.warning(
                    "       %s | value=%s | old=%s | new=%s",
                    ch["type"], ch["name"], ch["old"], ch["new"],
                )

    log.info(
        "Integrity check complete: %d clean, %d modified (of %d total keys).",
        report["clean_keys"], report["modified_keys"], report["total_keys"],
    )
    return report


def save_integrity_report(report: dict, output_dir: Path = Path("logs")):
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    out = output_dir / "integrity_report.json"
    with open(out, "w") as f:
        json.dump(report, f, indent=2)
    log.info("Integrity report saved → %s", out)
    return out


if __name__ == "__main__":
    import argparse
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s [%(levelname)s] %(message)s")
    parser = argparse.ArgumentParser(description="Registry Integrity Checker")
    parser.add_argument("--baseline", default=str(BASELINE_FILE),
                        help="Path to baseline JSON file")
    args = parser.parse_args()

    report = run_integrity_check(Path(args.baseline))
    save_integrity_report(report)

    print(f"\n{'='*55}")
    print(f"  Integrity check results — {report['timestamp'][:19]}")
    print(f"{'='*55}")
    print(f"  Total keys checked : {report['total_keys']}")
    print(f"  Clean (unchanged)  : {report['clean_keys']}")
    print(f"  Modified / drifted : {report['modified_keys']}")
    print(f"{'='*55}")