; Instalador de Nexo Security Suite (Inno Setup 6, gratuito).
; NO se compila a mano: lo hace tools\Instalador\construir-instalador.ps1, que antes publica
; el codigo (autocontenido) en una carpeta de preparacion y la pasa en /DOrigen=...
;
; Hace lo mismo que instalar-nexo.ps1 -Accion instalar:
;  - copia service, tray, desktop, autocompletado, extension e instalador a Archivos de programa\Nexo
;  - SYSTEM y Administradores control total; Usuarios solo leer y ejecutar (Nexo eleva ejecutables)
;  - registra NexoService (LocalSystem, inicio MANUAL) y la bandeja en el arranque
;  - acceso directo en el menu Inicio y entrada en Aplicaciones (la crea Inno)
; No activa ningun modulo opcional y no arranca el servicio. Los datos (%ProgramData%\Nexo y
; %LOCALAPPDATA%\Nexo) y las copias de seguridad NO se borran al desinstalar.

#ifndef Origen
  #error Pasa la carpeta publicada: ISCC /DOrigen=C:\ruta nexo.iss
#endif
#ifndef Version
  #define Version "0.1.0"
#endif

[Setup]
AppId={{6C1E2B6A-7F0B-4B6F-9C55-4E2E0A8B1D31}
AppName=Nexo Security Suite
AppVersion={#Version}
AppPublisher=Nexo
AppPublisherURL=https://github.com/raideersit/nexo-security-suite
DefaultDirName={autopf}\Nexo
DefaultGroupName=Nexo
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
SetupIconFile=..\..\assets\brand\png\windows\nexo.ico
UninstallDisplayIcon={app}\desktop\nexo-desktop.exe
LicenseFile=..\..\LICENSE
OutputDir={#OutputDir}
OutputBaseFilename=Nexo-Setup-{#Version}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=no

[Languages]
Name: "spanish"; MessagesFile: "compiler:Languages\Spanish.isl"

[Tasks]
Name: "automatico"; Description: "Iniciar el servicio de Nexo con Windows (por omision queda en inicio manual)"; Flags: unchecked
Name: "iniciar"; Description: "Iniciar el servicio al terminar la instalacion"; Flags: unchecked

[Files]
; La configuracion del servicio no se pisa en una actualizacion (conserva los modulos que el usuario activo).
Source: "{#Origen}\service\appsettings.json"; DestDir: "{app}\service"; Flags: onlyifdoesntexist uninsneveruninstall
Source: "{#Origen}\service\*"; DestDir: "{app}\service"; Excludes: "appsettings.json"; Flags: recursesubdirs ignoreversion
Source: "{#Origen}\tray\*"; DestDir: "{app}\tray"; Flags: recursesubdirs ignoreversion
Source: "{#Origen}\desktop\*"; DestDir: "{app}\desktop"; Flags: recursesubdirs ignoreversion
Source: "{#Origen}\autocompletado\*"; DestDir: "{app}\autocompletado"; Flags: recursesubdirs ignoreversion
Source: "{#Origen}\extension\*"; DestDir: "{app}\extension"; Flags: recursesubdirs ignoreversion
Source: "{#Origen}\instalador\*"; DestDir: "{app}\instalador"; Flags: recursesubdirs ignoreversion

[Icons]
Name: "{commonprograms}\Nexo"; Filename: "{app}\desktop\nexo-desktop.exe"; WorkingDir: "{app}\desktop"; Comment: "Nexo Security Suite"

[Run]
; Los permisos y el registro del servicio van en [Code] (CurStepChanged), para poder avisar si fallan.
Filename: "{app}\desktop\nexo-desktop.exe"; Description: "Abrir Nexo"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallRun]
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\instalador\nexo-service.ps1"" -Accion desinstalar"; Flags: runhidden waituntilterminated; RunOnceId: "QuitarServicioNexo"
Filename: "{app}\autocompletado\nexo-autocompletar.exe"; Parameters: "--desinstalar"; Flags: runhidden skipifdoesntexist; RunOnceId: "QuitarAutocompletado"

[Code]
function ParametroAutomatico(Param: String): String;
begin
  if WizardIsTaskSelected('automatico') then Result := ' -Automatico' else Result := '';
end;

function Q(S: String): String;
begin
  Result := '''' + S + '''';
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Codigo: Integer;
  Registro, Cmd: String;
begin
  if CurStep <> ssPostInstall then Exit;

  // Permisos: por SID (los nombres cambian segun el idioma de Windows).
  WizardForm.StatusLabel.Caption := 'Protegiendo la carpeta de instalacion...';
  if (not Exec(ExpandConstant('{sys}\icacls.exe'),
        ExpandConstant('"{app}" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F *S-1-5-32-545:(OI)(CI)RX'),
        '', SW_HIDE, ewWaitUntilTerminated, Codigo)) or (Codigo <> 0) then
    SuppressibleMsgBox('No se pudieron restringir los permisos de la carpeta de instalacion (codigo ' + IntToStr(Codigo) +
      '). Nexo no se considera seguro hasta corregirlo.', mbError, MB_OK, IDOK);

  // Servicio y bandeja. La salida se guarda en un registro para ver la causa si falla.
  WizardForm.StatusLabel.Caption := 'Registrando el servicio de Nexo...';
  Registro := ExpandConstant('{app}\instalador\registro-instalacion.log');
  Cmd := '-NoProfile -ExecutionPolicy Bypass -Command "try { & ' + Q(ExpandConstant('{app}\instalador\nexo-service.ps1')) +
    ' -Accion instalar -Ruta ' + Q(ExpandConstant('{app}\service\nexo-service.exe')) +
    ' -Bandeja ' + Q(ExpandConstant('{app}\tray\nexo-tray.exe')) + ParametroAutomatico('') +
    ' *> ' + Q(Registro) + ' } catch { $_ | Out-File ' + Q(Registro) + ' -Append; exit 1 }"';
  if (not Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'), Cmd, '', SW_HIDE, ewWaitUntilTerminated, Codigo)) or (Codigo <> 0) then
    SuppressibleMsgBox('Nexo se copio, pero NO se pudo registrar el servicio (codigo ' + IntToStr(Codigo) + ').' + #13#10 +
      'Detalle en: ' + Registro + #13#10 + 'Vuelve a ejecutar el instalador.', mbError, MB_OK, IDOK)
  else if WizardIsTaskSelected('iniciar') then
    Exec(ExpandConstant('{sys}\sc.exe'), 'start NexoService', '', SW_HIDE, ewWaitUntilTerminated, Codigo);
end;

procedure ParaTodo;
var
  Codigo: Integer;
begin
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop NexoService', '', SW_HIDE, ewWaitUntilTerminated, Codigo);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM nexo-tray.exe /IM nexo-desktop.exe /IM nexo-autocompletar.exe', '', SW_HIDE, ewWaitUntilTerminated, Codigo);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Codigo: Integer;
begin
  Result := '';
  // Actualizacion: se para lo que corre y se quita el servicio viejo (nexo-service.ps1 se niega si ya existe). Los datos quedan.
  ParaTodo;
  Exec(ExpandConstant('{sys}\sc.exe'), 'delete NexoService', '', SW_HIDE, ewWaitUntilTerminated, Codigo);
  Sleep(1500);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then ParaTodo;
end;
