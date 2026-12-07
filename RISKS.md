# Risk register

| ID | Risk | Impact | Mitigation | Status |
|---|---|---|---|---|
| R-01 | Product must be router-agnostic; no universal block/list API exists | Tier 2 features vary per router; some routers offer nothing | Three-tier design (D-16); Tier 1 + Manual Block Assistant work everywhere; connectors only claim verified capabilities | OPEN |
| R-02 | Windows adapter/driver hides traffic (managed mode) | Missed detections; incomplete device list | Always show visibility notice; label inventory "observed by this computer"; test adapter early (Phase 2) | OPEN |
| R-03 | Python 3.11 is the target; development sandbox runs 3.12 | Version-specific bugs | Test on the owner's 3.11 machine; CI matrix later | OPEN |
| R-04 | Capture, Npcap and the Windows installer cannot be tested in the Linux sandbox | Phase 2 and 12 results need the owner's PC | Provide exact commands; never report unrun tests as passed | OPEN |
| R-05 | Scope expansion vs 9-month schedule | Core incomplete | Build in plan order; router control last and conditional | OPEN |
| R-06 | PyQt6 is GPL | Licence obligations on distribution | Decision D-02; note in report; Qt isolated in `ui/` | ACCEPTED |
| R-07 | Pickled model files can execute code if replaced | Local code execution | SHA-256 verification + user-data directory permissions; consider skops/ONNX later | OPEN |
| R-08 | MAC randomisation breaks device recognition | Wrong trust decisions | Identity confidence, needs-review state, never auto-trust on MAC alone | OPEN (Phase 3/4) |
| R-09 | False positives (ARP/DHCP churn, caching DNS) | Alarm fatigue | Cooldowns, corroboration, tuning on baseline | OPEN (Phase 5) |
| R-11 | Normalisation costs ~18-85k pkt/s per thread in the sandbox; a flood beyond the real Windows rate drops packets | Flood evidence may be partly lost (but is counted) | Drops are visible; measure on target PC; optimise fast-path or sample if needed (Phase 6/11) | OPEN |
| R-12 | Npcap detection is a file-location heuristic; Scapy's `running` flag precedes adapter open | False "installed" or late failure | Unit-tested; start() uses a settle period; confirm on Windows | OPEN |
| R-10 | Legacy detector gaps (unbounded ARP table, no corroboration, parsing inside capture callback) | Weak detection / dropped packets | Refactor during migration; see GAP_ANALYSIS.md | OPEN |
| R-13 | Default ML margin (0.05) flagged 6.1% of synthetic normal windows | Alarm fatigue / misses the 5% target | Tune on the real baseline, freeze before tests; margin 0.10 gave 1.2% on synthetic data | OPEN |
| R-14 | PyInstaller/Inno build never run; frozen resource lookup (migrations) fixed but unverified | Installer fails on clean machine | Run checklist section G | OPEN |
| R-15 | No real router adapter; "any router" means Tier 1 + manual assistant | Owner expectation | Documented in ROUTER_SUPPORT.md; add adapters per device with lab evidence | ACCEPTED |
| R-16 | Local data unencrypted; no app login | Local access = approve/untrust ability | Windows account protection; document; consider DPAPI/login later | OPEN |
| R-17 | Real-world traffic is less regular than the simulator | Simulated rates overstate performance | Lab evaluation (EVALUATION_REPORT.md) | OPEN |
