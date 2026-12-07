@echo off
REM Builds dist\WiFiDefender\WiFiDefender.exe  (run inside the activated virtual environment)
pip install pyinstaller
pyinstaller --noconfirm --windowed --name WiFiDefender ^
  --hidden-import scapy.layers.all ^
  --collect-submodules sklearn.ensemble ^
  --collect-submodules sklearn.tree ^
  --collect-submodules sklearn.utils ^
  main.py
echo.
echo Done. Test dist\WiFiDefender\WiFiDefender.exe, then compile installer.iss with Inno Setup.
pause
