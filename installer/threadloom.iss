; Inno Setup 6 installer script for threadloom (chatsync)
; Build with:
;   ISCC.exe installer\threadloom.iss
; Output:
;   installer\dist\threadloom-Setup-0.1.0-x64.exe

#ifndef MyAppVersion
  #define MyAppVersion "0.2.1"
#endif
#define MyAppName "threadloom"
#define MyAppPublisher "philipmoe"
#define MyAppURL "https://github.com/philipmoe/threadloom"
#define MyDaemonExe "chatsync-daemon.exe"
#define MyUiExe "chatsync-ui.exe"
#define MyRunValueName "chatsync"

[Setup]
AppId={{B8F3D2C1-6A4E-4E9B-8C7D-2F1A5E9B3C40}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}/issues
AppUpdatesURL={#MyAppURL}/releases
; Defaults to per-user (%LOCALAPPDATA%\Programs\threadloom) with no admin prompt,
; while allowing users who want an all-users install to choose it in the wizard.
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=dist
OutputBaseFilename=threadloom-Setup-{#MyAppVersion}-x64
SetupIconFile=threadloom.ico
UninstallDisplayIcon={app}\threadloom.ico
UninstallDisplayName={#MyAppName}
LicenseFile=..\LICENSE-MIT
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
DisableProgramGroupPage=yes
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "autostart"; Description: "Start {#MyAppName} automatically when I sign in to Windows"; GroupDescription: "Startup:"
Name: "desktopicon"; Description: "Create a &desktop shortcut"; GroupDescription: "Shortcuts:"; Flags: unchecked

[Files]
Source: "..\target\release\{#MyDaemonExe}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\{#MyUiExe}"; DestDir: "{app}"; Flags: ignoreversion
Source: "threadloom.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE-MIT"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE-APACHE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\docs\*"; DestDir: "{app}\docs"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\{#MyAppName}\{#MyAppName}"; Filename: "{app}\{#MyUiExe}"; IconFilename: "{app}\threadloom.ico"; Comment: "Open threadloom Dashboard"
Name: "{autoprograms}\{#MyAppName}\{#MyAppName} Tray Daemon"; Filename: "{app}\{#MyDaemonExe}"; IconFilename: "{app}\threadloom.ico"; Comment: "Start threadloom background tray daemon"
Name: "{autoprograms}\{#MyAppName}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyUiExe}"; IconFilename: "{app}\threadloom.ico"; Comment: "Open threadloom Dashboard"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "{#MyRunValueName}"; ValueData: """{app}\{#MyDaemonExe}"""; Flags: uninsdeletevalue; Tasks: autostart

[Run]
Filename: "{app}\{#MyDaemonExe}"; Description: "Start {#MyAppName} background tray daemon"; Flags: nowait postinstall skipifsilent
Filename: "{app}\{#MyUiExe}"; Description: "Open {#MyAppName} Dashboard"; Flags: nowait postinstall skipifsilent
Filename: "{app}\{#MyDaemonExe}"; Flags: nowait skipifnotsilent; Check: ShouldRelaunchDaemon
Filename: "{app}\{#MyUiExe}"; Flags: nowait skipifnotsilent; Check: ShouldReopenUi

[Code]
function HasParamFlag(const Flag: String): Boolean;
var
  I: Integer;
begin
  Result := False;
  for I := 1 to ParamCount do
    if CompareText(ParamStr(I), Flag) = 0 then
    begin
      Result := True;
      Exit;
    end;
end;

function ShouldRelaunchDaemon: Boolean;
begin
  Result := HasParamFlag('/RELAUNCH=1');
end;

function ShouldReopenUi: Boolean;
begin
  Result := HasParamFlag('/REOPENUI=1');
end;

procedure StopRunningApp;
var
  ResultCode: Integer;
begin
  { Do NOT pass /T: during auto-update the daemon spawns this installer. }
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM {#MyUiExe}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM {#MyDaemonExe}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(250);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  StopRunningApp;
  Result := '';
end;

function InitializeUninstall(): Boolean;
begin
  StopRunningApp;
  Result := True;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
  begin
    { Also clean up autostart if the user enabled it later from inside the Dashboard. }
    RegDeleteValue(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Run', '{#MyRunValueName}');
  end;
end;
