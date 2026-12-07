# Build the Windows application (one-folder) and, if Inno Setup is installed, the installer.
# Run from the repository root in the activated .venv. NOT yet verified on a clean Windows machine.
$ErrorActionPreference = "Stop"
.\.venv\Scripts\python -m pip install pyinstaller
.\.venv\Scripts\python -m PyInstaller --noconfirm --clean --windowed --onedir --name WiFiDefender `
    --paths src --collect-data wifi_defender --collect-submodules scapy.layers --collect-submodules sklearn `
    --hidden-import wifi_defender.storage.migrations scripts\launch.py
Write-Host "Built: dist\WiFiDefender\WiFiDefender.exe"
$iscc = "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe"
if (Test-Path $iscc) { & $iscc installer\wifi_defender.iss; Write-Host "Installer: installer\Output" }
else { Write-Host "Inno Setup 6 not found; skipping installer. Install it from https://jrsoftware.org/isinfo.php" }
