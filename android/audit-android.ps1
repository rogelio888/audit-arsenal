<#
.SYNOPSIS
  Auditoría forense de solo lectura para Android vía ADB (USB o Depuración inalámbrica).
#>
param(
  [string]$Target = ""
)

$ErrorActionPreference = "SilentlyContinue"
$RootDir = Split-Path -Parent $PSScriptRoot
$ReportDir = Join-Path $RootDir "reports"
New-Item -ItemType Directory -Path $ReportDir -Force | Out-Null

$adbExe = (Get-Command adb -ErrorAction SilentlyContinue).Source
if (-not $adbExe) { $adbExe = "C:\Android\platform-tools\adb.exe" }
if (-not (Test-Path $adbExe)) {
  Write-Error "No se encontró adb.exe. Instala Android Platform Tools."
  exit 1
}

if ($Target) {
  & $adbExe connect $Target | Out-Null
  $adbArgs = @("-s", $Target)
} else {
  $adbArgs = @()
}

$devicesOut = & $adbExe devices
if (-not ($devicesOut | Select-String "\bdevice\b")) {
  Write-Host "No hay ningún dispositivo autorizado conectado." -ForegroundColor Red
  Write-Host "Salida de 'adb devices':"
  $devicesOut
  exit 1
}

$Stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$ReportPath = Join-Path $ReportDir "android-audit-$Stamp.md"
$Lines = [System.Collections.Generic.List[string]]::new()
function Add-Line([string]$Text = "") {
  $Lines.Add($Text)
  Write-Host $Text
}
function Adb-Shell([string]$Cmd) {
  $argList = $adbArgs + @("shell", $Cmd)
  return (& $adbExe @argList 2>&1) -join "`n"
}

Add-Line "# Auditoría Forense Android (ADB) — $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
Add-Line ""

# 1. Device & Integrity
Add-Line "## 1. Dispositivo e Integridad del Sistema"
$mfg   = (Adb-Shell "getprop ro.product.manufacturer").Trim()
$model = (Adb-Shell "getprop ro.product.model").Trim()
$rel   = (Adb-Shell "getprop ro.build.version.release").Trim()
$patch = (Adb-Shell "getprop ro.build.version.security_patch").Trim()
$vboot = (Adb-Shell "getprop ro.boot.verifiedbootstate").Trim()
$lock  = (Adb-Shell "getprop ro.boot.flash.locked").Trim()
$dbg   = (Adb-Shell "getprop ro.debuggable").Trim()

Add-Line "- **Dispositivo:** $mfg $model | **Android:** $rel | **Parche:** $patch"
Add-Line "- **Verified Boot:** ``$vboot`` | **Bootloader Locked:** ``$lock`` | **ro.debuggable:** ``$dbg``"
Add-Line ""

# 2. High-Risk Permissions (Spyware / Stalkerware vectors)
Add-Line "## 2. Permisos Críticos (Vectores de Spyware)"
$acc = (Adb-Shell "settings get secure enabled_accessibility_services").Trim()
$not = (Adb-Shell "settings get secure enabled_notification_listeners").Trim()
$adm = (Adb-Shell "dumpsys device_policy | grep -iE 'Admin|package=' | head -n 20").Trim()
$ovl = (Adb-Shell "cmd appops query-op SYSTEM_ALERT_WINDOW allow").Trim()
$ins = (Adb-Shell "cmd appops query-op REQUEST_INSTALL_PACKAGES allow").Trim()
$allf = (Adb-Shell "cmd appops query-op MANAGE_EXTERNAL_STORAGE allow").Trim()
$usg = (Adb-Shell "cmd appops query-op GET_USAGE_STATS allow").Trim()

Add-Line "- **Servicios de Accesibilidad:** ``$acc``"
Add-Line "- **Notification Listeners:** ``$not``"
Add-Line "- **Device Admins:**"
Add-Line "``````text"
Add-Line $adm
Add-Line "``````"
Add-Line "- **Overlay (SYSTEM_ALERT_WINDOW):** ``$($ovl -replace '\r?\n', ', ')``"
Add-Line "- **Instalar APKs (REQUEST_INSTALL_PACKAGES):** ``$($ins -replace '\r?\n', ', ')``"
Add-Line "- **Todos los archivos (MANAGE_EXTERNAL_STORAGE):** ``$($allf -replace '\r?\n', ', ')``"
Add-Line "- **Estadísticas de uso (GET_USAGE_STATS):** ``$($usg -replace '\r?\n', ', ')``"
Add-Line ""

# 3. Third-party Packages grouped by Installer
Add-Line "## 3. Aplicaciones de Terceros e Instalador"
$pkgs = (Adb-Shell "pm list packages -3 -i | sort") -split "`r?`n" | Where-Object { $_ -match '^package:' }
$sideloaded = @()
$playStore = @()
foreach ($line in $pkgs) {
  if ($line -match 'installer=com\.android\.vending') {
    $playStore += $line
  } else {
    $sideloaded += $line
  }
}
Add-Line "### 3.1 Instaladas fuera de Play Store / Instalador Externo ($($sideloaded.Count))"
if ($sideloaded.Count -eq 0) {
  Add-Line "- Ninguna."
} else {
  foreach ($s in $sideloaded) { Add-Line "- **$s**" }
}
Add-Line ""
Add-Line "### 3.2 Instaladas desde Play Store ($($playStore.Count))"
foreach ($p in $playStore) { Add-Line "- $p" }
Add-Line ""

# 4. Active User Processes & Battery
Add-Line "## 4. Procesos de Usuario Activos y Batería"
$bat = (Adb-Shell "dumpsys battery | grep -E 'level|status|temperature'").Trim()
Add-Line "- **Batería:** ``$($bat -replace '\r?\n', ' | ')``"
$procs = (Adb-Shell "ps -A -o USER,PID,NAME | grep -E '^u0_a' | head -n 45").Trim()
Add-Line "``````text"
Add-Line $procs
Add-Line "``````"

$Lines | Set-Content -Path $ReportPath -Encoding UTF8
Write-Host "`nReporte guardado en: $ReportPath" -ForegroundColor Green
