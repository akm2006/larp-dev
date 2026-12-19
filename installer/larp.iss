; LARP — Lightweight Adaptive Routing Panel (Inno Setup 6 Script)

#define MyAppName "LARP"
#define MyAppVersion "2.0.0"
#define MyAppPublisher "LARP Contributors"
#define MyAppURL "https://github.com/akm2006/larp"
#define MyAppExeName "larp.exe"

[Setup]
AppId={{D9A6D4A7-649B-488D-892C-5E4A2930F701}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}/issues
DefaultDirName={localappdata}\LARP
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir=..\dist
OutputBaseFilename=LARP-Setup-x64
SetupIconFile=..\assets\larp.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName} - Lightweight Adaptive Routing Panel
LicenseFile=..\LICENSE
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
CloseApplications=yes
CloseApplicationsFilter={#MyAppExeName}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "autostart"; Description: "Start LARP automatically when Windows starts"; GroupDescription: "Additional options:"
Name: "assoc_vpn"; Description: "Open .ovpn, .wg, and unassociated .conf VPN files with LARP"; GroupDescription: "Additional options:"
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional options:"; Flags: unchecked

[Files]
Source: "..\target\release\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\drivers\amd64\wireguard.dll"; DestDir: "{app}\drivers\amd64"; Flags: ignoreversion
Source: "..\drivers\amd64\wintun.dll"; DestDir: "{app}\drivers\amd64"; Flags: ignoreversion
Source: "..\drivers\WIREGUARD-PREBUILT-LICENSE.txt"; DestDir: "{app}\licenses"; Flags: ignoreversion
Source: "..\drivers\WINTUN-PREBUILT-LICENSE.txt"; DestDir: "{app}\licenses"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{autoprograms}\{#MyAppName} Setup Wizard"; Filename: "{app}\{#MyAppExeName}"; Parameters: "--wizard"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "LARP"; ValueData: """{app}\{#MyAppExeName}"""; Flags: uninsdeletevalue; Tasks: autostart
Root: HKCU; Subkey: "Software\Classes\LARP.VpnProfile"; ValueType: string; ValueData: "LARP VPN Configuration"; Flags: uninsdeletekey; Tasks: assoc_vpn
Root: HKCU; Subkey: "Software\Classes\LARP.VpnProfile\DefaultIcon"; ValueType: string; ValueData: """{app}\{#MyAppExeName}"",0"; Tasks: assoc_vpn
Root: HKCU; Subkey: "Software\Classes\LARP.VpnProfile\shell\open"; ValueType: string; ValueData: "Import into LARP"; Tasks: assoc_vpn
Root: HKCU; Subkey: "Software\Classes\LARP.VpnProfile\shell\open\command"; ValueType: string; ValueData: """{app}\{#MyAppExeName}"" ""%1"""; Tasks: assoc_vpn
Root: HKCU; Subkey: "Software\Classes\.ovpn"; ValueType: string; ValueData: "LARP.VpnProfile"; Flags: uninsdeletevalue; Tasks: assoc_vpn
Root: HKCU; Subkey: "Software\Classes\.ovpn\OpenWithProgids"; ValueType: none; ValueName: "LARP.VpnProfile"; Flags: uninsdeletevalue; Tasks: assoc_vpn
Root: HKCU; Subkey: "Software\Classes\.wg"; ValueType: string; ValueData: "LARP.VpnProfile"; Flags: uninsdeletevalue; Tasks: assoc_vpn
Root: HKCU; Subkey: "Software\Classes\.wg\OpenWithProgids"; ValueType: none; ValueName: "LARP.VpnProfile"; Flags: uninsdeletevalue; Tasks: assoc_vpn
Root: HKCU; Subkey: "Software\Classes\.conf\OpenWithProgids"; ValueType: none; ValueName: "LARP.VpnProfile"; Flags: uninsdeletevalue; Tasks: assoc_vpn
Root: HKCU; Subkey: "Software\Classes\.conf"; ValueType: string; ValueData: "LARP.VpnProfile"; Flags: uninsdeletevalue; Check: IsConfUnowned; Tasks: assoc_vpn
Root: HKCU; Subkey: "Software\Classes\SystemFileAssociations\.conf\shell\ImportToLARP"; ValueType: string; ValueData: "Import into LARP"; Flags: uninsdeletekey; Tasks: assoc_vpn
Root: HKCU; Subkey: "Software\Classes\SystemFileAssociations\.conf\shell\ImportToLARP"; ValueName: "Icon"; ValueType: string; ValueData: """{app}\{#MyAppExeName}"",0"; Tasks: assoc_vpn
Root: HKCU; Subkey: "Software\Classes\SystemFileAssociations\.conf\shell\ImportToLARP\command"; ValueType: string; ValueData: """{app}\{#MyAppExeName}"" ""%1"""; Tasks: assoc_vpn

[Run]
Filename: "{app}\{#MyAppExeName}"; Parameters: "--wizard"; Description: "Launch LARP First-Run Setup Wizard"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
Type: files; Name: "{localappdata}\LARP\larp.log"
Type: files; Name: "{localappdata}\LARP\larp.log.old"

[Code]
function LarpServiceExists(const ServiceName: String): Boolean;
var
  ExitCode: Integer;
begin
  Result := Exec(ExpandConstant('{sys}\sc.exe'), 'query "' + ServiceName + '"',
    '', SW_HIDE, ewWaitUntilTerminated, ExitCode) and (ExitCode = 0);
end;

function HasManagedSystemServices(): Boolean;
begin
  Result := FileExists(ExpandConstant('{localappdata}\LARP\vpn_pool.ini')) or
    DirExists(ExpandConstant('{commonappdata}\LARP')) or
    LarpServiceExists('LarpWgTunnel$larp_warp') or
    LarpServiceExists('LarpWgTunnel$larp_warp_sec') or
    LarpServiceExists('LarpMasqueTunnel$warp') or
    LarpServiceExists('LarpKillSwitch') or
    LarpServiceExists('LarpSingBox');
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  ExitCode: Integer;
  Started: Boolean;
begin
  if CurUninstallStep <> usUninstall then
    Exit;
  if not HasManagedSystemServices() then
    Exit;
  Started := ShellExec('runas', ExpandConstant('{app}\{#MyAppExeName}'),
    '--uninstall --pool-path "' + ExpandConstant('{localappdata}\LARP\vpn_pool.ini') + '"',
    '', SW_HIDE, ewWaitUntilTerminated, ExitCode);
  if (not Started) or (ExitCode <> 0) then
  begin
    SuppressibleMsgBox('Windows could not complete LARP service cleanup. Close LARP and retry uninstall with administrator approval.',
      mbError, MB_OK, IDOK);
    Abort;
  end;
end;

function IsConfUnowned(): Boolean;
var
  ProgId: String;
begin
  Result := True;
  if RegQueryStringValue(HKCR, '.conf', '', ProgId) then
  begin
    if (ProgId <> '') and (CompareText(ProgId, 'LARP.VpnProfile') <> 0) then
      Result := False;
  end;
  if RegQueryStringValue(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\.conf\UserChoice', 'ProgId', ProgId) then
  begin
    if (ProgId <> '') and (CompareText(ProgId, 'LARP.VpnProfile') <> 0) then
      Result := False;
  end;
end;
