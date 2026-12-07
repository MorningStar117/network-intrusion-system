# Implementation status (v0.9.0)

**241 automated tests pass** (ruff and mypy-strict clean) in the Linux sandbox.

**First Windows run (owner, Python 3.11+, Npcap NOT installed): 236 passed, 3 failed, 1 skipped.** Failures were (a) two IPv6 test fixtures that made
Scapy probe the network for a MAC (test bug; fixtures now use explicit MACs and a conftest guard forbids network resolution) and (b) a REAL bug:
`datetime.fromtimestamp` raises OSError for pre-1970 values on Windows (now fixed in `iso_from_epoch`, with a regression test). The skip is the
loopback capture test (no loopback sniffing on Windows). Real capture is still unverified until Npcap is installed.

**Everything below is built and tested in a Linux sandbox (Python 3.12, headless Qt, loopback capture). Nothing has been run on Windows,
with Npcap, a real Wi-Fi adapter, a real router, or in a laboratory.** Use docs/user-guide/WINDOWS_ACCEPTANCE_CHECKLIST.md.

| Phase | Built | Verified how | Still unverified |
|---|---|---|---|
| 0 Requirements/decisions | DECISIONS, RISKS, TRACEABILITY, GAP_ANALYSIS, ML_FEATURES | Documents | Owner/supervisor approval; retention defaults; targets |
| 1 Skeleton | settings, logging, migrations, backup/restore, retention | unit + integration tests | Windows paths/permissions |
| 2 Capture | normaliser (ARP/IPv4/TCP/UDP/ICMP/DNS/DHCP), bounded queue service, adapter list, Npcap check, diagnostics | fake sources, real Scapy on loopback | Npcap, real Wi-Fi adapter, admin-rights behaviour |
| 3 Devices | inventory, identity rules, passive observation, DHCP names, OUI (user-supplied list), opt-in active ARP sweep | unit + pipeline tests (sweep via injected sender) | sweep with real `srp` on Windows |
| 4 Trust | approve/untrust/revoke, append-only audit, review flags, self-computer policy | tests + GUI tests | - |
| 5 Rules | ARP, DNS, DoS (exact sliding window), new-device; engine with isolation | 29 detector tests + simulated evaluation | real attack traffic |
| 6 Per-device monitoring | 1-s windows, per-device direction, 1-min persistence, charts | tests | Windows capture visibility |
| 7 ML | 11 features, baseline, time-split training, registry with hash check, per-device models (experimental), scoring | tests; sim FP 6.1% at default margin | real baseline; per-device model value |
| 8 Alerts | dedup/escalation, lifecycle, notes, search, CSV, HTML report, tray notifications | tests | tray on real Windows |
| 9 Access control | **Re-scoped (D-16):** connector framework, MOCK connector, Manual Block Assistant, audited actions | tests | **No real router adapter exists** |
| 10 GUI | all 11 screens functional, first-run dialog, demo mode, settings with validation, support bundle | 31 GUI tests (offscreen) | real display, DPI, accessibility audit |
| 11 Evaluation | simulated harness + lab protocol + usability protocol | harness runs | **laboratory measurements and usability study not done** |
| 12 Packaging | PyInstaller script, Inno Setup script (Npcap check, uninstall-data prompt) | scripts written | **never run; clean-machine install untested** |

## Known weaknesses (honest)
* ML false-positive rate on synthetic normal traffic is 6.1% at the default margin (target 5%); tune on the real baseline.
* ARP detection needs a prior observation of the binding; attacks between other devices are invisible in managed mode.
* Capture throughput on Windows is unmeasured; drops are counted and raised as SYS-002 events.
* Per-device ML models need ~200 busy windows per device and are experimental.
* No application login/roles; audit names are self-entered.
* Local data is not encrypted at rest.
