import argparse
import logging
import sys
from pathlib import Path

BASE_DIR = Path(__file__).parent
LOG_DIR  = BASE_DIR / "logs"
LOG_DIR.mkdir(parents=True, exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(LOG_DIR / "toolkit.log"),
        logging.StreamHandler(sys.stdout),
    ],
)
log = logging.getLogger(__name__)

BANNER = r"""
+======================================================+
|    Windows Registry Monitoring System -- Blue Team   |
+======================================================+
"""


def cmd_baseline(_args):
    from registry_monitor import load_config, capture_baseline
    keys = load_config()
    capture_baseline(keys)
    log.info("Baseline captured for %d keys.", len(keys))


def cmd_monitor(args):
    from registry_monitor import monitor
    from report_generator import generate_report
    events = monitor(
        interval_seconds=args.interval,
        iterations=args.iterations,
    )
    if events:
        generate_report(change_events=events)


def cmd_scan(_args):
    from autorun_detector  import scan_autoruns,       save_autorun_report
    from malware_patterns  import scan_malware_patterns, save_pattern_report
    from report_generator  import generate_report

    autoruns = scan_autoruns()
    save_autorun_report(autoruns, LOG_DIR)

    patterns = scan_malware_patterns()
    save_pattern_report(patterns, LOG_DIR)

    html = generate_report(
        autorun_entries=autoruns,
        pattern_alerts=patterns,
        output_dir=LOG_DIR,
    )
    log.info("Scan report -> %s", html)
    print(f"\n  Autorun entries  : {len(autoruns)}")
    print(f"  Suspicious       : {sum(1 for a in autoruns if a['suspicious'])}")
    print(f"  Pattern alerts   : {len(patterns)}")


def cmd_integrity(_args):
    from integrity_checker import run_integrity_check, save_integrity_report
    report = run_integrity_check()
    save_integrity_report(report, LOG_DIR)


def cmd_report(_args):
    from report_generator import generate_report
    html = generate_report(output_dir=LOG_DIR)
    log.info("Report → %s", html)


def cmd_full(args):
    log.info("=== FULL PIPELINE START ===")
    cmd_baseline(args)

    from autorun_detector import scan_autoruns, save_autorun_report
    from malware_patterns import scan_malware_patterns, save_pattern_report
    autoruns = scan_autoruns()
    save_autorun_report(autoruns, LOG_DIR)
    patterns = scan_malware_patterns()
    save_pattern_report(patterns, LOG_DIR)

    from registry_monitor import monitor
    events = monitor(interval_seconds=args.interval, iterations=args.iterations or 3)

    from integrity_checker import run_integrity_check, save_integrity_report
    integrity = run_integrity_check()
    save_integrity_report(integrity, LOG_DIR)

    from report_generator import generate_report
    html = generate_report(
        change_events=events,
        pattern_alerts=patterns,
        autorun_entries=autoruns,
        integrity_results=integrity.get("results", []),
        output_dir=LOG_DIR,
    )
    log.info("=== FULL PIPELINE DONE → %s ===", html)


def main():
    print(BANNER)
    parser = argparse.ArgumentParser(
        description="Windows Registry Monitoring Toolkit",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("baseline",  help="Capture registry baseline snapshot")

    mon = sub.add_parser("monitor", help="Live registry monitoring loop")
    mon.add_argument("--interval",   type=int, default=30,
                     help="Poll interval in seconds (default: 30)")
    mon.add_argument("--iterations", type=int, default=0,
                     help="Number of poll cycles; 0 = infinite (default: 0)")

    sub.add_parser("scan",      help="One-shot autorun + malware pattern scan")
    sub.add_parser("integrity", help="Compare current state to baseline")
    sub.add_parser("report",    help="Re-generate HTML report from log files")

    full = sub.add_parser("full", help="Full pipeline (baseline → scan → monitor → report)")
    full.add_argument("--interval",   type=int, default=30)
    full.add_argument("--iterations", type=int, default=3)

    args = parser.parse_args()

    dispatch = {
        "baseline":  cmd_baseline,
        "monitor":   cmd_monitor,
        "scan":      cmd_scan,
        "integrity": cmd_integrity,
        "report":    cmd_report,
        "full":      cmd_full,
    }
    dispatch[args.command](args)


if __name__ == "__main__":
    main()