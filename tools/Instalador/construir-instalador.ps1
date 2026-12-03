<#
.SYNOPSIS
  Construye Nexo-Setup-<version>.exe con Inno Setup. NO instala nada: solo publica y empaqueta (no necesita administrador).

.EXAMPLE
  .\tools\Instalador\construir-instalador.ps1
  .\tools\Instalador\construir-instalador.ps1 -Version 0.2.0 -Salida C:\Users\yo\Desktop
#>
[CmdletBinding()]
param(
    [string]$Version = '0.1.0',
    [string]$Salida = (Join-Path $PSScriptRoot '..\..\dist')
)
$ErrorActionPreference = 'Stop'

$iscc = @(
    (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe'),
    (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe'),
    (Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe')
) | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $iscc) { throw 'Falta Inno Setup 6 (gratuito): winget install JRSoftware.InnoSetup' }

New-Item -ItemType Directory -Force -Path $Salida | Out-Null
$Salida = (Resolve-Path $Salida).Path
$prep = Join-Path ([IO.Path]::GetTempPath()) ('nexo-instalador-' + [guid]::NewGuid().ToString('N'))
try {
    # Reutiliza la publicacion del instalador por guion (sin administrador, sin servicio, sin registro).
    & (Join-Path $PSScriptRoot 'instalar-nexo.ps1') -Accion instalar -SoloPublicar -Autocontenido -Destino $prep
    if (-not (Test-Path (Join-Path $prep 'service\nexo-service.exe'))) { throw 'La publicacion no dejo nexo-service.exe.' }
    & $iscc "/DOrigen=$prep" "/DVersion=$Version" "/DOutputDir=$Salida" (Join-Path $PSScriptRoot 'nexo.iss')
    if ($LASTEXITCODE -ne 0) { throw "ISCC fallo ($LASTEXITCODE)." }
}
finally { Remove-Item -Recurse -Force $prep -ErrorAction SilentlyContinue }

Get-Item (Join-Path $Salida "Nexo-Setup-$Version.exe") | Select-Object FullName, @{ n = 'MB'; e = { [math]::Round($_.Length / 1MB, 1) } }
