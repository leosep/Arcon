; Arcón per-user installer (Inno Setup 6). No administrator rights, no services, no registry keys outside HKCU.
; Built locally by scripts/build-installer.ps1 -- there is no CI/CD pipeline for releases.
;
; The uninstaller never touches %APPDATA%\Arcon: the encrypted vault, its rolling backups and settings survive an
; uninstall on purpose (a reinstall or a repair must not destroy the user's data).

#ifndef AppVersion
  #define AppVersion "0.9.0"
#endif
#ifndef SourceDir
  #define SourceDir "..\artifacts\publish\win-x64"
#endif

[Setup]
AppId={{6E4B1C7A-3D2F-4A64-9B58-2C7A0E5D9F31}
AppName=Arcón
AppVersion={#AppVersion}
AppVerName=Arcón {#AppVersion}
AppPublisher=Arcon
AppPublisherURL=https://github.com/leosep/Arcon
AppSupportURL=https://github.com/leosep/Arcon/issues
DefaultDirName={localappdata}\Programs\Arcon
DefaultGroupName=Arcón
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\artifacts
OutputBaseFilename=Arcon-Setup-{#AppVersion}-win-x64
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
SetupLogging=yes
UninstallDisplayName=Arcón
UninstallDisplayIcon={app}\Arcon.exe
SetupIconFile=..\src\Arcon.App\Assets\arcon.ico
VersionInfoVersion={#AppVersion}
VersionInfoProductName=Arcón
VersionInfoDescription=Arcón installer

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "spanish"; MessagesFile: "compiler:Languages\Spanish.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\Arcón"; Filename: "{app}\Arcon.exe"
Name: "{group}\{cm:UninstallProgram,Arcón}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\Arcón"; Filename: "{app}\Arcon.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\Arcon.exe"; Description: "{cm:LaunchProgram,Arcón}"; Flags: nowait postinstall skipifsilent
