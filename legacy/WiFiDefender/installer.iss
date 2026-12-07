; Inno Setup script - wraps the PyInstaller output into a Windows installer.
[Setup]
AppName=Wi-Fi Defender
AppVersion=1.0.0
DefaultDirName={autopf}\WiFiDefender
DefaultGroupName=Wi-Fi Defender
OutputBaseFilename=WiFiDefender-Setup
Compression=lzma
SolidCompression=yes
PrivilegesRequired=admin

[Files]
Source: "dist\WiFiDefender\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion

[Icons]
Name: "{group}\Wi-Fi Defender"; Filename: "{app}\WiFiDefender.exe"
Name: "{commondesktop}\Wi-Fi Defender"; Filename: "{app}\WiFiDefender.exe"

[Code]
function InitializeSetup(): Boolean;
begin
  Result := True;
  if not RegKeyExists(HKLM, 'SOFTWARE\Npcap') then
    MsgBox('Wi-Fi Defender needs Npcap to capture packets.' + #13#10 +
           'Please install it from https://npcap.com after this setup finishes.',
           mbInformation, MB_OK);
end;
