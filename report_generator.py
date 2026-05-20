import json
import logging
from datetime import datetime
from pathlib import Path

log = logging.getLogger(__name__)

BASE_DIR    = Path(__file__).parent
LOGS_DIR    = BASE_DIR / "logs"
REPORT_HTML = LOGS_DIR / "registry_report.html"
REPORT_JSON = LOGS_DIR / "registry_report.json"


# ── HTML template ──────────────────────────────────────────────────────────────

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Registry Monitor Report — {generated_at}</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: Consolas, 'Courier New', monospace;
          background: #0d1117; color: #c9d1d9; line-height: 1.6; }}
  header {{ background: #161b22; border-bottom: 2px solid #21262d;
            padding: 24px 32px; }}
  header h1 {{ color: #58a6ff; font-size: 22px; letter-spacing: 1px; }}
  header .meta {{ color: #8b949e; font-size: 13px; margin-top: 4px; }}
  .container {{ max-width: 1100px; margin: 0 auto; padding: 24px 32px; }}
  .section {{ margin-bottom: 32px; }}
  .section h2 {{ font-size: 15px; letter-spacing: 1px; text-transform: uppercase;
                 color: #58a6ff; border-left: 3px solid #58a6ff;
                 padding-left: 10px; margin-bottom: 14px; }}
  .summary-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
                   gap: 12px; margin-bottom: 24px; }}
  .stat-card {{ background: #161b22; border: 1px solid #30363d;
                border-radius: 6px; padding: 16px; text-align: center; }}
  .stat-card .num  {{ font-size: 32px; font-weight: bold; }}
  .stat-card .label {{ font-size: 12px; color: #8b949e; margin-top: 4px; }}
  .num.red    {{ color: #f85149; }}
  .num.orange {{ color: #d29922; }}
  .num.green  {{ color: #3fb950; }}
  .num.blue   {{ color: #58a6ff; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th {{ background: #21262d; color: #8b949e; padding: 8px 12px;
        text-align: left; font-weight: normal; border-bottom: 1px solid #30363d; }}
  td {{ padding: 7px 12px; border-bottom: 1px solid #21262d;
        vertical-align: top; word-break: break-all; }}
  tr:hover td {{ background: #161b22; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 4px;
            font-size: 11px; font-weight: bold; letter-spacing: 0.5px; }}
  .badge.HIGH     {{ background: #4a1c1c; color: #f85149; border: 1px solid #7a2020; }}
  .badge.MEDIUM   {{ background: #3d2e00; color: #d29922; border: 1px solid #6a4d00; }}
  .badge.LOW      {{ background: #1c3a2a; color: #3fb950; border: 1px solid #2a5a3a; }}
  .badge.ADDED    {{ background: #1c3a2a; color: #3fb950; border: 1px solid #2a5a3a; }}
  .badge.DELETED  {{ background: #4a1c1c; color: #f85149; border: 1px solid #7a2020; }}
  .badge.MODIFIED {{ background: #3d2e00; color: #d29922; border: 1px solid #6a4d00; }}
  .badge.OK       {{ background: #1c3a2a; color: #3fb950; border: 1px solid #2a5a3a; }}
  .badge.FAIL     {{ background: #4a1c1c; color: #f85149; border: 1px solid #7a2020; }}
  .badge.SUSP     {{ background: #4a1c1c; color: #f85149; border: 1px solid #7a2020; }}
  .badge.CLEAN    {{ background: #1c3a2a; color: #3fb950; border: 1px solid #2a5a3a; }}
  .path {{ color: #79c0ff; }}
  .data {{ color: #ffa657; }}
  footer {{ text-align: center; padding: 24px;
            color: #484f58; font-size: 12px; border-top: 1px solid #21262d; }}
  .empty {{ color: #484f58; font-style: italic; padding: 12px 0; }}
</style>
</head>
<body>
<header>
  <h1>&#x1F6E1; Windows Registry Monitor — Change Report</h1>
  <div class="meta">Generated: {generated_at} &nbsp;|&nbsp;
                    Hostname: {hostname} &nbsp;|&nbsp;
                    User: {username}</div>
</header>

<div class="container">

  <!-- Summary cards -->
  <div class="section">
    <h2>Executive summary</h2>
    <div class="summary-grid">
      <div class="stat-card">
        <div class="num blue">{total_changes}</div>
        <div class="label">Registry changes</div>
      </div>
      <div class="stat-card">
        <div class="num red">{high_alerts}</div>
        <div class="label">HIGH alerts</div>
      </div>
      <div class="stat-card">
        <div class="num orange">{pattern_hits}</div>
        <div class="label">Malware patterns</div>
      </div>
      <div class="stat-card">
        <div class="num orange">{suspicious_autoruns}</div>
        <div class="label">Suspicious autoruns</div>
      </div>
      <div class="stat-card">
        <div class="num {integrity_color}">{integrity_ok}</div>
        <div class="label">Integrity OK keys</div>
      </div>
      <div class="stat-card">
        <div class="num red">{integrity_fail}</div>
        <div class="label">Integrity failures</div>
      </div>
    </div>
  </div>

  <!-- Registry changes -->
  <div class="section">
    <h2>Registry change log ({total_changes} events)</h2>
    {changes_table}
  </div>

  <!-- Malware patterns -->
  <div class="section">
    <h2>Malware pattern alerts ({pattern_hits} matched)</h2>
    {patterns_table}
  </div>

  <!-- Autorun entries -->
  <div class="section">
    <h2>Autorun entries ({total_autoruns} found, {suspicious_autoruns} suspicious)</h2>
    {autorun_table}
  </div>

  <!-- Integrity results -->
  <div class="section">
    <h2>Registry integrity check</h2>
    {integrity_table}
  </div>

</div>
<footer>Windows Registry Monitoring System &mdash; Blue Team Toolkit</footer>
</body>
</html>
"""


# ── Table builders ─────────────────────────────────────────────────────────────

def _badge(text: str, cls: str = "") -> str:
    cls = cls or text
    return f'<span class="badge {cls}">{text}</span>'


def _changes_table(events: list[dict]) -> str:
    if not events:
        return '<p class="empty">No changes detected during this session.</p>'
    rows = ""
    for e in events:
        sev = e.get("severity", "LOW")
        rows += (
            f"<tr><td>{e['timestamp'][:19]}</td>"
            f"<td>{_badge(e['change_type'])}</td>"
            f"<td>{_badge(sev)}</td>"
            f"<td class='path'>{e['key_path']}</td>"
            f"<td>{e.get('value_name', '')}</td>"
            f"<td class='data'>{e.get('old_data', '—')}</td>"
            f"<td class='data'>{e.get('new_data', '—')}</td></tr>"
        )
    return (
        "<table><tr><th>Timestamp</th><th>Type</th><th>Severity</th>"
        "<th>Key path</th><th>Value</th><th>Old data</th><th>New data</th></tr>"
        f"{rows}</table>"
    )


def _patterns_table(patterns: list[dict]) -> str:
    if not patterns:
        return '<p class="empty">No malware patterns matched.</p>'
    rows = ""
    for p in patterns:
        rows += (
            f"<tr><td>{p['timestamp'][:19]}</td>"
            f"<td>{_badge(p['severity'])}</td>"
            f"<td>{p['description']}</td>"
            f"<td class='path'>{p['key_path']}</td>"
            f"<td>{p['value_name']}</td>"
            f"<td class='data'>{p['live_data']}</td></tr>"
        )
    return (
        "<table><tr><th>Timestamp</th><th>Severity</th><th>Description</th>"
        "<th>Key path</th><th>Value</th><th>Live data</th></tr>"
        f"{rows}</table>"
    )


def _autorun_table(entries: list[dict]) -> str:
    if not entries:
        return '<p class="empty">No autorun entries found.</p>'
    rows = ""
    for e in entries:
        badge = _badge("SUSP") if e["suspicious"] else _badge("CLEAN")
        rows += (
            f"<tr><td>{badge}</td>"
            f"<td class='path'>{e['key_path']}</td>"
            f"<td>{e['value_name']}</td>"
            f"<td class='data'>{e['value_data']}</td>"
            f"<td>{e['reason']}</td></tr>"
        )
    return (
        "<table><tr><th>Status</th><th>Key path</th>"
        "<th>Value name</th><th>Executable / data</th><th>Reason</th></tr>"
        f"{rows}</table>"
    )


def _integrity_table(results: list[dict]) -> str:
    if not results:
        return '<p class="empty">No integrity data available. Run integrity checker first.</p>'
    rows = ""
    for r in results:
        badge = _badge("OK") if r["integrity_ok"] else _badge("FAIL")
        changes_summary = ", ".join(
            f"{c['type']} {c['name']}" for c in r.get("changes", [])
        ) or "—"
        rows += (
            f"<tr><td>{badge}</td>"
            f"<td class='path'>{r['key_path']}</td>"
            f"<td>{r['current_hash'][:16]}…</td>"
            f"<td>{changes_summary}</td></tr>"
        )
    return (
        "<table><tr><th>Status</th><th>Key path</th>"
        "<th>Current hash (truncated)</th><th>Changes from baseline</th></tr>"
        f"{rows}</table>"
    )


# ── Main entry point ───────────────────────────────────────────────────────────

def generate_report(
    change_events:   list[dict] | None = None,
    pattern_alerts:  list[dict] | None = None,
    autorun_entries: list[dict] | None = None,
    integrity_results: list[dict] | None = None,
    output_dir:      Path = LOGS_DIR,
) -> Path:
   
    import socket, os

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    # Load from disk if not provided
    def _load(filepath: Path) -> list:
        if filepath.exists():
            with open(filepath) as f:
                data = json.load(f)
            return data if isinstance(data, list) else data.get("results", [])
        return []

    change_events    = change_events    or _load(output_dir / "registry_changes.json")
    pattern_alerts   = pattern_alerts   or _load(output_dir / "malware_pattern_alerts.json")
    autorun_entries  = autorun_entries  or _load(output_dir / "autorun_scan.json")
    integrity_results = integrity_results or _load(output_dir / "integrity_report.json")

    # Enrich change events with severity
    from registry_monitor import classify_severity
    for e in change_events:
        if "severity" not in e:
            e["severity"] = classify_severity(e.get("key_path", ""), e)

    # Stats
    total_changes      = len(change_events)
    high_alerts        = sum(1 for e in change_events if e.get("severity") == "HIGH")
    pattern_hits       = len(pattern_alerts)
    total_autoruns     = len(autorun_entries)
    suspicious_autoruns = sum(1 for a in autorun_entries if a.get("suspicious"))
    integrity_ok_count = sum(1 for r in integrity_results if r.get("integrity_ok"))
    integrity_fail     = len(integrity_results) - integrity_ok_count
    integrity_color    = "green" if integrity_fail == 0 else "red"

    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    html = HTML_TEMPLATE.format(
        generated_at       = generated_at,
        hostname           = socket.gethostname(),
        username           = os.environ.get("USERNAME", "unknown"),
        total_changes      = total_changes,
        high_alerts        = high_alerts,
        pattern_hits       = pattern_hits,
        suspicious_autoruns = suspicious_autoruns,
        total_autoruns     = total_autoruns,
        integrity_ok       = integrity_ok_count,
        integrity_fail     = integrity_fail,
        integrity_color    = integrity_color,
        changes_table      = _changes_table(change_events),
        patterns_table     = _patterns_table(pattern_alerts),
        autorun_table      = _autorun_table(autorun_entries),
        integrity_table    = _integrity_table(integrity_results),
    )

    out_html = output_dir / "registry_report.html"
    out_html.write_text(html, encoding="utf-8")
    log.info("HTML report saved → %s", out_html)

    # Also save consolidated JSON
    out_json = output_dir / "registry_report.json"
    with open(out_json, "w") as f:
        json.dump({
            "generated_at":      generated_at,
            "change_events":     change_events,
            "pattern_alerts":    pattern_alerts,
            "autorun_entries":   autorun_entries,
            "integrity_results": integrity_results,
        }, f, indent=2)
    log.info("JSON report saved → %s", out_json)

    return out_html


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s [%(levelname)s] %(message)s")
    path = generate_report()
    print(f"Report generated → {path}")
