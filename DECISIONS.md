# Decisions log

Status: **PROPOSED** = chosen by the AI developer under delegated authority, awaiting owner/supervisor
confirmation. **CONFIRMED** = explicitly decided by the project owner.

| ID | Decision | Status | Rationale / consequence |
|---|---|---|---|
| D-01 | Migrate existing code into the plan's `src/wifi_defender/` layout (original preserved in `legacy/`) | PROPOSED (owner: "you choose") | Reuses tested detector/window logic; avoids rewrite risk. |
| D-02 | Qt binding: **PyQt6** | CONFIRMED | Matches proposal and legacy code. GPL: a distributed build must be GPL-compatible or use a Riverbank commercial licence. Qt is confined to `ui/` so a later switch to PySide6 is cheap. |
| D-03 | Package layout follows the **plan** (`discovery/`, `network_control/`, `alerts/`), not SRS §12.3 names | PROPOSED | Plan is the master brief. SRS names map 1:1 (see TRACEABILITY.md). |
| D-04 | Phase order follows the **plan's 12 phases**; mapped to the SRS 9-month timeline later | PROPOSED | Plan builds trust and rules before UI polish. |
| D-05 | Trust and enforcement are separate columns: `trust_status` (UNKNOWN/TRUSTED/UNTRUSTED) and `enforcement_status` (NONE/REQUESTED/IN_PROGRESS/BLOCKED/FAILED/UNKNOWN) | PROPOSED | Plan 6.2 / SRS FR-020. DB CHECK constraints enforce it. |
| D-06 | No specific router; vendor-neutral connector + clearly labelled mock; no real disconnect/block claimed unless a connector verifies it | CONFIRMED (superseded in scope by D-16) | Plan §16 final paragraph. |
| D-16 | **Router-agnostic product** (owner requirement): three tiers - universal passive/active-ARP, pluggable connectors, Manual Block Assistant. Supersedes "one router first". See docs/router-integration/ROUTER_AGNOSTIC_STRATEGY.md | CONFIRMED | No universal router API exists; claims limited to what each tier can verify. |
| D-07 | Unknown-device policy: **alert_only** only; config validation rejects anything else | PROPOSED | Plan 3.4, SRS FR-029/FR-091. |
| D-08 | Data access: plain `sqlite3` + small repository layer (no SQLAlchemy) | PROPOSED | Fewer dependencies; schema is small; migrations are plain SQL with checksums. |
| D-09 | Config: JSON + explicit dataclass validation (no pydantic/YAML) | PROPOSED | No new dependencies; no secrets in config. |
| D-10 | Severity levels: INFORMATIONAL, LOW, MEDIUM, HIGH, CRITICAL | PROPOSED | SRS FR-072 (legacy had 4). |
| D-11 | Notifications: in-app + optional Windows tray | PROPOSED | SRS FR-075 is Must; plan §16 left open. |
| D-12 | Audit tables (trust history, network actions + status log) are append-only via DB triggers | PROPOSED | FR-026, FR-088. Action outcomes live in a separate append-only status log. |
| D-13 | Timestamps: UTC ISO-8601 text with `Z`; local time for display only | PROPOSED | Plan §9. |
| D-14 | Model files are verified by stored SHA-256 before loading; legacy `joblib.load` of unverified files is not carried over | PROPOSED | Plan 7.5 "safe loading". Pickle is still the container, so hash check only protects against tampering, not a malicious file the app itself wrote. Documented in RISKS. |
| D-15 | Eleven ML features fixed per SRS FR-056 (see docs/requirements/ML_FEATURES.md) | PROPOSED | Matches proposal §3.3 and legacy code. |

| D-17 | DoS rules use an EXACT sliding 1-s window (bounded deque per source) | PROPOSED | Fixed buckets let a flood straddling a boundary evade the threshold (found by simulated evaluation). |
| D-18 | No NumPy substitute for scikit-learn: if sklearn is missing, ML is reported unavailable | PROPOSED | Supersedes the earlier idea of a labelled fallback; avoids a second, unvalidated model. |
| D-19 | Demo mode = in-process synthetic traffic + separate demo database | PROPOSED | Keeps simulated devices/alerts out of real inventory. |
| D-20 | Vendor names come only from a user-supplied OUI list; none bundled | PROPOSED | Plan: never invent manufacturer names. |
| D-21 | The monitoring computer's own adapter MAC is auto-trusted by audited POLICY and cannot be blocked from the app | PROPOSED | Avoids self-alerts; evidence is the OS adapter list. |
| D-22 | Active ARP sweep: opt-in, private IPv4 only, <=1024 hosts | PROPOSED | Tier-1 router-agnostic discovery with safety limits. |

## Still open (owner / supervisor)
OD-01..03 router details are **no longer blocking** (D-16); OD-09 reference Windows machine + adapter,
retention defaults (365 d events / 180 d observations / 30 d activity are placeholders), supervisor approval of the
90% / 5% / 5 s targets, role separation (admin/operator/viewer), 802.1X (deferred), quarantine (deferred).
