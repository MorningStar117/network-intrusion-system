# Traceability (origin: PROPOSAL_RETAINED / EXPANDED_REQUIREMENT / DESIGN_SAFEGUARD / OPEN_DECISION)

Status: **Impl** = implemented and sandbox-tested; **WinPending** = needs the Windows acceptance checklist; **Lab** = needs laboratory evaluation.

| SRS IDs | Requirement area | Origin | Code | Tests | Status |
|---|---|---|---|---|---|
| FR-001..007 | Startup, diagnostics, interface choice, start/stop, sessions, counters | PROPOSAL / SAFEGUARD | `capture/*`, `diagnostics/*`, `ui/live_monitoring.py`, `ui/diagnostics_page.py` | `test_capture_service`, `test_live_scapy_capture`, `test_capture_pages` | Impl, WinPending |
| FR-010..019 | Inventory, provenance, history, presence, search | EXPANDED | `discovery/*` | `test_inventory_trust`, `test_full_gui` | Impl |
| FR-020..029 | Trust states, audit, no auto-trust, policy | EXPANDED / SAFEGUARD | `trust/*`, DB CHECK + triggers | `test_inventory_trust`, `test_database` | Impl |
| FR-030..038 | Network/per-device monitoring, visibility notice | PROPOSAL / EXPANDED | `analytics/*`, `ui/live_monitoring.py`, dashboard | `test_analytics_ml`, `test_pipeline` | Impl, WinPending |
| FR-040..050 | ARP/DNS/DoS/new-device/anomaly detection, evidence | PROPOSAL / EXPANDED | `detection/*` | `test_detectors` (29), `test_pipeline`, `tools/evaluate` | Impl, Lab |
| FR-055..063 | Isolation Forest, baseline, validation, safe failure | PROPOSAL / EXPANDED | `ml/*`, `ui/ml_page.py` | `test_analytics_ml`, `test_pipeline`, `test_full_gui` | Impl, Lab |
| FR-070..077 | Alerts, lifecycle, search, notifications, CSV/report | PROPOSAL / EXPANDED | `alerts/*`, `reporting/*`, `ui/alerts_page.py`, `ui/history_page.py` | `test_alerts_reporting`, `test_full_gui` | Impl, WinPending (tray) |
| FR-080..091 | Connector interface, capabilities, confirmation, audit, no deauth | EXPANDED / SAFEGUARD | `network_control/*` | `test_network_control`, `test_full_gui` | Impl (MOCK + manual only) |
| FR-100..106 | Settings, validation, export, backup, logs, clean shutdown | PROPOSAL / EXPANDED | `core/config.py`, `ui/settings_page.py`, `storage/*` | `test_config`, `test_alerts_reporting`, `test_full_gui` | Impl |
| NFR-001..003 | 90% / 5% / 5 s targets | OPEN_DECISION | `tools/evaluate.py` | simulated only | **Lab** |
| NFR-004..006 | Resource use, drops, responsiveness | SAFEGUARD | counters, SYS-002 | `test_capture_pages` (responsiveness) | Impl, WinPending, Lab |
| OD-01..05 | Router choice | superseded by D-16 | `ROUTER_SUPPORT.md` | - | Closed (agnostic) |

Module mapping (SRS 12.3 -> repo): inventory->discovery, access_control->network_control, incidents->alerts, gui->ui, integrations->network_control/adapters.
