; Inno Setup script for Wi-Fi Defender. Npcap is a SEPARATE prerequisite and is NOT bundled or redistributed.
; Not yet verified on a clean Windows machine - follow docs/user-guide/WINDOWS_ACCEPTANCE_CHECKLIST.md.
#define AppName "Wi-Fi Defender"
#define AppVersion "0.9.1"

[Setup]
AppId={{6F3B2D1A-5C0E-4B7A-9E11-WIFIDEFENDER}
AppName={#AppName}
AppVersion={#AppVersion}
DefaultDirName={autopf}\WiFiDefender
DefaultGroupName={#AppName}
OutputBaseFilename=WiFiDefender-Setup-{#AppVersion}
Compression=lzma2
SolidCompression=yes
PrivilegesRequired=admin
ArchitecturesInstallIn64BitMode=x64compatible
UninstallDisplayIcon={app}\WiFiDefender.exe

[Files]
Source: "..\dist\WiFiDefender\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\WiFiDefender.exe"
Name: "{group}\{#AppName} (demo, simulated traffic)"; Filename: "{app}\WiFiDefender.exe"; Parameters: "--demo"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\WiFiDefender.exe"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked

[Code]
function NpcapInstalled: Boolean;
begin
  Result := FileExists(ExpandConstant('{sys}\Npcap\wpcap.dll')) or FileExists(ExpandConstant('{sys}\wpcap.dll'));
end;

function InitializeSetup: Boolean;
begin
  Result := True;
  if not NpcapInstalled then
    MsgBox('Npcap was not found. Wi-Fi Defender needs Npcap for live packet capture.' + #13#10 + #13#10 +
           'Install it from https://npcap.com (read its licence terms) before starting monitoring. ' +
           'You can continue installing now; the demo mode works without Npcap.', mbInformation, MB_OK);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
    if MsgBox('Also delete your Wi-Fi Defender data (device inventory, alerts, settings, logs) in ' +
              ExpandConstant('{userappdata}\WiFiDefender') + '?' + #13#10 + 'Choose No to keep it.',
              mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
      DelTree(ExpandConstant('{userappdata}\WiFiDefender'), True, True, True);
end;
