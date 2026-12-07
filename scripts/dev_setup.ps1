# Windows development setup. Requires Python 3.11 and (for capture, Phase 2+) Npcap.
py -3.11 -m venv .venv
.\.venv\Scripts\python -m pip install --upgrade pip
.\.venv\Scripts\python -m pip install -e ".[dev]"
Write-Host "Done. Run: .\scripts\run_tests.ps1   then   .\.venv\Scripts\python -m wifi_defender"
