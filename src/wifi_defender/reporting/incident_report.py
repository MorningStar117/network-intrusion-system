"""Self-contained, escaped HTML report (SRS FR-077). States range, filters and coverage limits."""

from __future__ import annotations

import html
import json
from datetime import UTC, datetime
from typing import Any

from ..alerts.alert_service import AlertService

COVERAGE = ("Coverage: events come only from traffic visible to the monitoring computer (and the router/"
            "controller client list when connected). Heuristic findings are possibilities, not proof. "
            "Packet contents are never recorded.")


def build_report_html(alerts: AlertService, events: list[dict[str, Any]], title: str,
                      range_text: str, filters_text: str) -> str:
    e = html.escape
    counts: dict[str, int] = {}
    for ev in events:
        counts[ev["severity"]] = counts.get(ev["severity"], 0) + 1
    parts = [
        "<!doctype html><html><head><meta charset='utf-8'><title>", e(title), "</title><style>"
        "body{font-family:Segoe UI,Arial,sans-serif;margin:2em;color:#111;max-width:60em}"
        "table{border-collapse:collapse;width:100%}td,th{border:1px solid #999;padding:4px 8px;text-align:left;"
        "vertical-align:top}th{background:#eee}.sev{font-weight:bold}.note{background:#f6f6f6;padding:.6em;"
        "border-left:4px solid #888}pre{white-space:pre-wrap}</style></head><body>",
        f"<h1>{e(title)}</h1>",
        f"<p>Generated (UTC): {e(datetime.now(UTC).strftime('%Y-%m-%d %H:%M:%S'))}<br>Time range: {e(range_text)}"
        f"<br>Filters: {e(filters_text)}<br>Events: {len(events)}</p>",
        f"<p class='note'>{e(COVERAGE)}</p>",
        "<h2>Summary by severity</h2><ul>",
        *[f"<li>{e(k)}: {v}</li>" for k, v in sorted(counts.items())], "</ul><h2>Events</h2>"]
    for ev in events:
        full = alerts.get(ev["event_id"]) or ev
        parts.append(
            f"<h3><span class='sev'>[{e(full['severity'])}]</span> {e(full['category'])} / {e(full['rule_id'])} "
            f"({e(full['detection_method'])})</h3><table>"
            f"<tr><th>First / last seen (UTC)</th><td>{e(full['first_seen'])} / {e(full['last_seen'])} "
            f"(x{full['occurrences']})</td></tr>"
            f"<tr><th>Status</th><td>{e(full['status'])}</td></tr>"
            f"<tr><th>Device</th><td>{e(str(full.get('device_name') or 'not linked'))}</td></tr>"
            f"<tr><th>Source / target</th><td>{e(str(full.get('source') or '-'))} / {e(str(full.get('target') or '-'))}</td></tr>"
            f"<tr><th>What happened</th><td>{e(full['description'])}</td></tr>"
            f"<tr><th>Suggested step</th><td>{e(str(full.get('recommended_step') or '-'))}</td></tr>"
            f"<tr><th>Limitations</th><td>{e(str(full.get('limitations') or '-'))}</td></tr>")
        for evd in full.get("evidence", []):
            try:
                pretty = json.dumps(json.loads(evd["evidence_json"]), indent=2)
            except ValueError:
                pretty = evd["evidence_json"]
            parts.append(f"<tr><th>Evidence</th><td><pre>{e(pretty)}</pre></td></tr>")
        if full.get("admin_notes"):
            parts.append(f"<tr><th>Administrator notes</th><td><pre>{e(full['admin_notes'])}</pre></td></tr>")
        parts.append("</table>")
    parts.append("</body></html>")
    return "".join(parts)
