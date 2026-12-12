; LARP — Lightweight Adaptive Routing Panel (Inno Setup 6 Script)

#define MyAppName "LARP"
#define MyAppVersion "1.3.0"
#define MyAppPublisher "LARP Contributors"
#define MyAppURL "https://github.com/larp-panel/larp"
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
UninstallDisplayName={#MyAppName} — Lightweight Adaptive Routing Panel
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
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional options:"; Flags: unchecked

[Files]
Source: "..\target\release\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{autoprograms}\{#MyAppName} Setup Wizard"; Filename: "{app}\{#MyAppExeName}"; Parameters: "--wizard"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "LARP"; ValueData: """{app}\{#MyAppExeName}"""; Flags: uninsdeletevalue; Tasks: autostart

[Run]
Filename: "{app}\{#MyAppExeName}"; Parameters: "--wizard"; Description: "Launch LARP First-Run Setup Wizard"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{app}\{#MyAppExeName}"; Parameters: "--uninstall --pool-path ""{localappdata}\LARP\vpn_pool.ini"""; Verb: "runas"; Flags: shellexec runhidden waituntilterminated; Check: HasManagedSystemServices; RunOnceId: "LarpCleanupServices"

[UninstallDelete]
Type: files; Name: "{localappdata}\LARP\larp.log"
Type: files; Name: "{localappdata}\LARP\larp.log.old"

[Code]
function HasManagedSystemServices(): Boolean;
begin
  Result := DirExists(ExpandConstant('{commonappdata}\LARP'));
end;
