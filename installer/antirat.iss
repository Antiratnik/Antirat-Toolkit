[Setup]
AppId={{8E9A74B1-4F2C-4D31-9B10-6A8C2E9D1107}
AppName=AntiRAT
AppVersion=1.2.0
AppPublisher=AntiRAT Toolkit
DefaultDirName={autopf}\AntiRAT
DefaultGroupName=AntiRAT
DisableProgramGroupPage=yes
OutputDir=..\dist
OutputBaseFilename=AntiRAT_InnoSetup
SetupIconFile=..\assets\antirat.ico
UninstallDisplayIcon={app}\antirat_gui.exe
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

[Languages]
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "..\dist\AntiRAT\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\AntiRAT"; Filename: "{app}\antirat_gui.exe"; IconFilename: "{app}\assets\antirat.ico"
Name: "{autoprograms}\Удалить AntiRAT"; Filename: "{app}\Uninstall.exe"; IconFilename: "{app}\assets\antirat.ico"
Name: "{autodesktop}\AntiRAT"; Filename: "{app}\antirat_gui.exe"; IconFilename: "{app}\assets\antirat.ico"; Tasks: desktopicon

[Run]
Filename: "{app}\antirat_gui.exe"; Description: "Запустить AntiRAT"; Flags: nowait postinstall skipifsilent
