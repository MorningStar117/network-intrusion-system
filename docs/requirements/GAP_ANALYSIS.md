# Legacy prototype (`legacy/WiFiDefender`) - disposition

| Legacy module | Disposition |
|---|---|
| detectors (ARP/DNS/DoS), engine, anomaly, models | **Re-implemented** to the SRS (evidence, time-bounded state, gateway corroboration, sliding windows, common event contract, hash-verified models) |
| sniffer | Replaced by `capture/` (callback only enqueues; failures visible) |
| storage, config | Replaced by migrated schema and validated settings |
| gui | Replaced by 11-screen GUI on a service layer |
| simulator | Replaced by `tools/` (in-process synthetic traffic + scenarios + evaluation) |
| installer.iss, build_exe.bat | Replaced by `installer/wifi_defender.iss`, `scripts/build_windows.ps1` |
| tests | Superseded by the new suite (the legacy suite still passes untouched) |

Delete `legacy/` after the Windows acceptance checklist passes.
