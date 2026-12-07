# Changelog

## 0.9.1 - fixes from the first Windows test run
- Fixed: timestamp conversion crashed on Windows for dates before 1970 (retention cutoffs).
- Fixed: test fixtures sent ARP/ND probes to resolve MACs; tests are now hermetic and guarded.

## 0.9.0 - feature complete, awaiting Windows/lab verification
- Devices: inventory with identity history, passive discovery (ARP/IP/DHCP), opt-in active ARP sweep, user-supplied OUI vendor list.
- Trust register (Unknown/Trusted/Untrusted) with append-only audit; needs-review flags; monitoring computer registered by policy.
- Detectors: ARP (3 rules), DNS (4 rules), DoS (4 rules, exact sliding window), new-device alert; evidence and limitations on every event.
- Analytics and ML: 1-s network and per-device windows, 11 features, baseline collection, Isolation Forest with time-ordered validation, hash-verified model registry, explainable scoring, per-device models (experimental).
- Alerts: dedup/escalation/recurrence, lifecycle, notes, search, CSV and HTML reports, tray notifications.
- Router-agnostic access control: connector framework, capability discovery, audited actions, "Blocked" only on confirmation, MOCK connector, Manual Block Assistant.
- GUI: all 11 screens, first-run notice, demo mode (`--demo`), settings validation, backup/staged restore, support bundle.
- Packaging scripts (PyInstaller, Inno Setup), documentation set, simulated evaluation harness.
- Fixes found by testing: fixed-bucket DoS window evasion; pipeline hot-path 4x faster (cached network parsing); frozen-build migration packaging.

## 0.2.0 - Phase 2 capture
Packet normaliser, capture service with bounded queue and visible failures, Npcap/adapter checks, diagnostics and live monitoring pages.

## 0.1.0 - Phase 1 foundation
Validated settings, redacting logs, migrated SQLite schema with append-only audit tables, GUI shell.
