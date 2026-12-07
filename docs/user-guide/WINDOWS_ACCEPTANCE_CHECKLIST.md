# Windows acceptance checklist (your final testing)

Everything below was **built and tested only in a Linux sandbox with headless Qt**. Tick each item on the real target PC and note failures; this is the evidence still missing for Phases 1, 2, 10, 12 and for Phase 11 (laboratory evaluation).

## A. Setup (record: Windows build, RAM, CPU, Wi-Fi adapter + driver, Python version)
- [ ] Python 3.11 installed; `scripts\dev_setup.ps1` succeeds
- [ ] `scripts\run_tests.ps1`: all tests pass (note any failure text; capture-dependent tests may skip)
- [ ] `python -m wifi_defender --check` prints OK

## B. Demo mode (no Npcap needed)
- [ ] `python -m wifi_defender --demo` opens; banner says DEMO/SIMULATED; Start monitoring; within ~1 minute alerts for ARP/DNS/DoS appear; devices appear; dashboard updates; closing the window exits cleanly

## C. Real capture
- [ ] Npcap installed; Diagnostics shows Npcap OK and your Wi-Fi adapter listed
- [ ] Start monitoring on the Wi-Fi adapter -> RUNNING; browse the web -> counters rise; Dropped stays ~0
- [ ] Unplug/disable the adapter while running -> state becomes FAILED with a reason, and a HIGH "capture stopped" alert appears
- [ ] Uninstall/hide Npcap (or run without admin if needed) -> clear guidance, no crash
- [ ] Devices screen shows your own computer as "This computer" (Trusted by policy) and the gateway; other devices appear when they talk to you or broadcast
- [ ] Enable active scan in Settings, scan your own LAN -> devices labelled ARP_SWEEP; a phone with a private MAC shows LOW confidence note
- [ ] Gateway IP auto-detected (Settings shows empty = auto); confirm ARP alerts on gateway are labelled gateway

## D. Detection in an ISOLATED lab you own (see EVALUATION_REPORT.md for the measurement protocol)
- [ ] ARP: standard ARP-poisoning tool/Scapy script aimed at your test PC and gateway, 20 runs
- [ ] DNS: forged DNS response racing the real one, 20 runs
- [ ] DoS: SYN / UDP / ICMP floods at increasing rates, 20 runs each
- [ ] Normal-use false-positive run (several hours) with baseline trained first
- [ ] Record detection rate, delay, alerts/hour, CPU and memory (Task Manager/Performance Monitor)

## E. Trust, alerts, reports
- [ ] Approve / mark untrusted / revoke; history shows your name; restart the app and confirm state persists
- [ ] Alert lifecycle and notes; CSV and HTML export open correctly in Excel/browser (formulas not executed)
- [ ] Pop-up notifications appear for MEDIUM+ alerts and for new devices

## F. Router behaviour
- [ ] No connector configured: block buttons disabled with explanation; Manual Block Assistant text is correct for YOUR router's admin page
- [ ] (Optional) Mock connector (Settings -> Router connector = mock): block/unblock/failure paths behave as described; banner says MOCK
- [ ] If you later build a real adapter: reconnect behaviour, failure handling, evidence in ROUTER_SUPPORT.md

## G. Packaging and clean machine
- [ ] `scripts\build_windows.ps1` builds `dist\WiFiDefender\WiFiDefender.exe` (migrations bundled: first start creates the database)
- [ ] Installer builds (Inno Setup 6); installs on a clean Windows VM; warns if Npcap missing; shortcuts incl. demo; uninstall offers to delete data
- [ ] App runs from the installed location; settings/logs under `%APPDATA%\WiFiDefender`

## H. Backup / restore, retention
- [ ] Settings -> Back up database; Restore from backup -> restart -> previous state returns; before-restore copy exists
- [ ] Corrupt backup file is rejected with a clear message

## I. Usability study (8-10 volunteers) - see USABILITY_STUDY.md
