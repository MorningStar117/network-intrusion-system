# Wi-Fi Defender

Windows desktop application for Wi-Fi security monitoring: device inventory and trust register, ARP/DNS/DoS detection, Isolation Forest
anomaly detection, incident records, and router-agnostic access management. Master brief: `WiFi_Defender_Master_Build_Plan_AI.md`.

**Status: v0.9.0 - feature complete, tested only in a Linux sandbox.** Windows/Npcap/real-adapter/router/laboratory verification is still to do:
see `IMPLEMENTATION_STATUS.md` and `docs/user-guide/WINDOWS_ACCEPTANCE_CHECKLIST.md`.

## Run (Windows, Python 3.11)
    scripts\dev_setup.ps1
    scripts\run_tests.ps1
    .venv\Scripts\python -m wifi_defender --demo     # simulated traffic, separate database, no Npcap needed
    .venv\Scripts\python -m wifi_defender            # real monitoring (install Npcap first: https://npcap.com)
    .venv\Scripts\python -m wifi_defender --check    # headless self-check
    .venv\Scripts\python -m wifi_defender.tools.evaluate   # SIMULATED evaluation (not lab results)
Build: `scripts\build_windows.ps1` (PyInstaller + Inno Setup).

## Any router
Works without router credentials (passive monitoring, optional active ARP scan, Manual Block Assistant). A router connector is only needed for
automatic disconnect/block, and only a MOCK connector exists today. See `docs/router-integration/`.

## Documents
`docs/architecture/ARCHITECTURE.md` - `docs/SECURITY_AND_PRIVACY.md` - `docs/DEVELOPER_GUIDE.md` - `docs/user-guide/USER_GUIDE.md` -
`docs/research-evaluation/EVALUATION_REPORT.md`, `USABILITY_STUDY.md` - `DECISIONS.md`, `RISKS.md`, `TEST_PLAN.md`, `CHANGELOG.md`.
`legacy/` holds the original prototype for reference.
