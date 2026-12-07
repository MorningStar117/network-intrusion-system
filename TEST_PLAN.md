# Test plan

Run: `python -m pytest` (GUI tests need `QT_QPA_PLATFORM=offscreen` on headless machines; set by `tests/conftest.py`).
Quality: `ruff check .` and `mypy`.

## Phase 1 (implemented)
| Area | Tests |
|---|---|
| Config | defaults valid; each invalid field rejected; bools not accepted as ints; all problems reported; atomic save; corrupt/invalid file moved aside; unknown keys ignored; no secret fields |
| Logging | secrets redacted (incl. Bearer tokens); not present in log file; idempotent setup |
| Database | idempotent migration; tamper detection; newer-DB refusal; failed migration rolls back; contiguous versions; FK + cascade; CHECK constraints (BLOCKED is not a trust state); append-only audit triggers; transaction rollback; SQL-injection inertness; integrity check |
| Bootstrap/CLI | first run; bad settings -> warning; restart persistence; `--version`; `--check`; clean failure on newer DB |
| GUI (offscreen) | 11 screens; navigation; dashboard shows real status and visibility notice; no fake monitoring/router status; placeholders labelled; close releases DB |

## Phase 2 (implemented)
| Area | Tests |
|---|---|
| Normaliser | ARP request/reply; SYN vs SYN-ACK; ICMP; UDP; DNS query/response; truncated and garbage DNS flagged malformed; IPv6/non-IP unsupported; no payload retained; immutability; long names truncated |
| Adapters/Npcap | ordering; enumeration failure -> CaptureError; Npcap found/missing/not-applicable |
| Capture service | counters; idempotent start/stop; start failure -> FAILED; restart; dead thread -> FAILED; bounded queue + reconciliation; sink/normaliser exceptions isolated; no parsing in capture thread; late packets ignored; DB session record; DB failure does not break capture |
| Real Scapy (no mocks) | bogus adapter fails visibly; loopback packet captured end-to-end |
| GUI | adapters listed; start/stop; live counters; failure and mid-capture death shown; no adapters; responsiveness under load; close stops capture; diagnostics Npcap/adapter failures with guidance |

## Phases 3-10 (implemented)
| Area | Tests |
|---|---|
| Detectors (29) | ARP: normal, gateway HIGH->CRITICAL, single change LOW, trusted-MAC exemption, expiry, multi-IP boundary, proxy-ARP exemption, eth mismatch, probes. DNS: normal, conflict, retransmit/round-robin not conflict, unmatched grace, wrong server, malformed, flood boundary, bounded state. DoS: boundary, window reset, SYN vs SYN-ACK, ICMP, trusted, distributed, **boundary-straddling flood regression**, steady-traffic false-positive. Engine isolation, reconfigure |
| Inventory/trust (23) | identity rules, no merge by hostname/IP, randomised MAC, controller-id strongest, throttling, presence, self policy, trust lifecycle/audit/evidence, append-only, recognition on return, review, sweep scope/cancel, OUI no-invention |
| Analytics/ML (19) | feature order and values, window closing/flush/late packets, direction attribution, device roll-up, training quality, validation split, reproducibility, bad data, baseline quality/save, registry round-trip/tamper/path-escape, explainable low-severity event |
| Alerts/reporting (18) | dedup matrix, escalation, recurrence, resolved->fresh incident, listener failure isolation, lifecycle audit, search, privacy, CSV injection, HTML escape, retention, backup/restore, support bundle |
| Network control (20) | confirmed block, no-confirmation refusal, unconfirmed/failed/timeout/crash never success, unblock, disconnect != block, capabilities, no connector, unmapped device, self protection, trust != blocked, manual UNVERIFIED, append-only audit, sync/offline |
| Pipeline (18) | end-to-end ARP/DNS/DoS, no false alerts on normal traffic, new-device dedup, stage isolation, ML train/score/failure/restart/tamper, scan off by default, settings apply, capture failure + drop events, mock-router block, activity persistence, thread shutdown, simulated evaluation |
| GUI (31 incl. capture pages, offscreen) | every screen, trust workflow, review banner, actions without/with connector, MOCK banner, alert lifecycle, exports, trust queue, ML page incl. failed training, settings validation/save/restore/backup, tray policy and failure isolation, demo mode end-to-end, first-run dialog |

## Needs the owner's Windows machine / lab
See docs/user-guide/WINDOWS_ACCEPTANCE_CHECKLIST.md and docs/research-evaluation/EVALUATION_REPORT.md.
