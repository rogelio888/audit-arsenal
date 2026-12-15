<#
.SYNOPSIS
  Auditoría forense de solo lectura para Windows (detección de consolas fantasma,
  persistencia, PowerShell sospechoso, procesos sin firma y conexiones externas).
#>
param(
  [int]$Hours = 24
)

$ErrorActionPreference = "SilentlyContinue"
$RootDir = Split-Path -Parent $PSScriptRoot
$ReportDir = Join-Path $RootDir "reports"
New-Item -ItemType Directory -Path $ReportDir -Force | Out-Null

$Stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$ReportPath = Join-Path $ReportDir "windows-audit-$Stamp.md"
$Since = (Get-Date).AddHours(-$Hours)

$Lines = [System.Collections.Generic.List[string]]::new()
function Add-Line([string]$Text = "") {
  $Lines.Add($Text)
  Write-Host $Text
}

Add-Line "# Auditoría Forense Windows — $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
Add-Line "Ventana analizada: últimas **$Hours horas** (desde $($Since.ToString('yyyy-MM-dd HH:mm:ss')))"
Add-Line ""

# 1. Windows Defender & Exclusions
Add-Line "## 1. Estado de Windows Defender y Exclusiones"
$mp = Get-MpComputerStatus
if ($mp) {
  Add-Line "- AntivirusEnabled: **$($mp.AntivirusEnabled)** | RealTimeProtection: **$($mp.RealTimeProtectionEnabled)** | TamperProtection: **$($mp.IsTamperProtected)**"
  $pref = Get-MpPreference
  if ($pref.ExclusionPath -or $pref.ExclusionProcess) {
    Add-Line "- **ATENCIÓN Exclusiones configuradas:**"
    foreach ($p in $pref.ExclusionPath) { Add-Line "  - Ruta excluida: ``$p``" }
    foreach ($pr in $pref.ExclusionProcess) { Add-Line "  - Proceso excluido: ``$pr``" }
  } else {
    Add-Line "- Sin exclusiones personalizadas visibles (o requiere privilegios de Administrador)."
  }
}
$threats = Get-MpThreatDetection | Select-Object -First 10
if ($threats) {
  Add-Line "- **Amenazas detectadas recientemente:**"
  foreach ($t in $threats) {
    Add-Line "  - $($t.InitialDetectionTime) | ThreatID: $($t.ThreatID) | Success: $($t.ActionSuccess)"
  }
}
Add-Line ""

# 2. PowerShell Operational 4104 / 4103 (Flashing Consoles & Encoded Commands)
Add-Line "## 2. Actividad PowerShell Reciente (Caza de Consolas Fantasma)"
$suspiciousPattern = '(?i)(-enc|-encodedcommand|frombase64string|downloadstring|downloadfile|invoke-expression|\biex\b|-w\s+hidden|-windowstyle\s+hidden|bypass|appdata\\local\\temp|\\users\\public)'
$psEvents = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational'; StartTime=$Since} |
  Where-Object { $_.Id -in @(4104, 4103, 4100) } |
  Select-Object -First 80

$flaggedPs = @()
foreach ($ev in $psEvents) {
  $msg = ($ev.Message -replace '\s+', ' ').Trim()
  if ($msg -match $suspiciousPattern) {
    $flaggedPs += [PSCustomObject]@{
      Time = $ev.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
      Id   = $ev.Id
      Snippet = $msg.Substring(0, [Math]::Min(220, $msg.Length))
    }
  }
}
Add-Line "- Eventos 4104/4103/4100 revisados: **$($psEvents.Count)** | Coincidencias con patrones de riesgo: **$($flaggedPs.Count)**"
foreach ($f in ($flaggedPs | Select-Object -First 20)) {
  Add-Line "  - [$($f.Time)] ID $($f.Id): ``$($f.Snippet)``"
}
Add-Line ""

# 3. Scheduled Tasks (Non-Microsoft & Recently Executed)
Add-Line "## 3. Tareas Programadas No-Microsoft y Recientes"
$nonMsTasks = Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' }
foreach ($task in $nonMsTasks) {
  $info = Get-ScheduledTaskInfo -TaskName $task.TaskName -TaskPath $task.TaskPath
  $exec = ($task.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' | '
  $recentTag = if ($info.LastRunTime -ge $Since) { " [RECIENTE: $($info.LastRunTime.ToString('MM-dd HH:mm:ss'))]" } else { "" }
  Add-Line "- **$($task.TaskPath)$($task.TaskName)** ($($task.State))$recentTag -> ``$exec``"
}
Add-Line ""

# 4. WMI Persistence (Fileless)
Add-Line "## 4. Persistencia WMI (EventFilters / CommandLineEventConsumers)"
$wmiConsumers = Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer
if ($wmiConsumers) {
  foreach ($c in $wmiConsumers) {
    Add-Line "- **ALERTA Consumer:** $($c.Name) -> ``$($c.CommandLineTemplate)``"
  }
} else {
  Add-Line "- Limpio: sin CommandLineEventConsumers activos."
}
Add-Line ""

# 5. Startup Run Keys & Folders
Add-Line "## 5. Entradas de Inicio (Run / RunOnce / Carpetas Startup)"
$runKeys = @(
  'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
  'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
  'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
  'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce'
)
foreach ($rk in $runKeys) {
  if (Test-Path $rk) {
    $props = Get-ItemProperty $rk
    $props.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object {
      Add-Line "- [$rk] **$($_.Name)**: ``$($_.Value)``"
    }
  }
}
$startupDirs = @("$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup", "C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp")
foreach ($sd in $startupDirs) {
  Get-ChildItem $sd -File | ForEach-Object { Add-Line "- [Startup] ``$($_.FullName)``" }
}
Add-Line ""

# 6. Running Shells & Processes from User/Temp Folders (with Signature check)
Add-Line "## 6. Procesos Activos en Rutas de Usuario / Temp o Consolas"
$procs = Get-CimInstance Win32_Process | Where-Object {
  $_.Name -match 'powershell|pwsh|cmd|wscript|cscript|mshta|conhost' -or
  ($_.ExecutablePath -and $_.ExecutablePath -match '\\Users\\.*\\AppData\\Local\\Temp|\\Users\\Public\\|\\Downloads\\')
}
foreach ($p in $procs) {
  $sigStatus = "N/A"
  if ($p.ExecutablePath -and (Test-Path $p.ExecutablePath)) {
    $sig = Get-AuthenticodeSignature -FilePath $p.ExecutablePath
    $sigStatus = $sig.Status
  }
  $cmdLine = if ($p.CommandLine) { $p.CommandLine.Substring(0, [Math]::Min(180, $p.CommandLine.Length)) } else { $p.ExecutablePath }
  Add-Line "- PID $($p.ProcessId) (Parent $($p.ParentProcessId)) **$($p.Name)** [Firma: ``$sigStatus``] -> ``$cmdLine``"
}
Add-Line ""

# 7. Non-System Services in Suspicious or User Paths (with Signature check)
Add-Line "## 7. Servicios en Rutas Sospechosas o Sin Firma"
$services = Get-CimInstance Win32_Service | Where-Object {
  $_.PathName -and $_.PathName -notmatch '^"?C:\\Windows\\system32\\'
}
$flaggedServices = 0
foreach ($s in $services) {
  $exePath = ($s.PathName -replace '^"([^"]+)".*$', '$1' -replace '^([^\s]+).*$', '$1').Trim()
  $isSuspiciousPath = $exePath -match '\\Users\\|\\AppData\\|\\Temp\\|\\ProgramData\\|\\Users\\Public\\|\\Downloads\\'
  $sigStatus = "Desconocida"
  if ($exePath -and (Test-Path $exePath)) {
    $sigStatus = (Get-AuthenticodeSignature -FilePath $exePath).Status
  }
  if ($isSuspiciousPath -or ($sigStatus -ne 'Valid' -and $sigStatus -ne 'Desconocida')) {
    $flaggedServices++
    Add-Line "- **$($s.Name)** ($($s.State) / $($s.StartMode)) [Firma: ``$sigStatus``] -> ``$($s.PathName)``"
  }
}
if ($flaggedServices -eq 0) {
  Add-Line "- Sin servicios en rutas de usuario/temp ni binarios sin firma detectados."
}
Add-Line ""

# 8. Active External TCP Connections
Add-Line "## 8. Conexiones de Red Externas Activas (Established)"
$conns = Get-NetTCPConnection -State Established | Where-Object { $_.RemoteAddress -notmatch '^(127\.0\.0\.1|::1)$' }
$seen = @{}
foreach ($c in $conns) {
  $proc = Get-Process -Id $c.OwningProcess
  $key = "$($proc.ProcessName)|$($c.RemoteAddress):$($c.RemotePort)"
  if (-not $seen.ContainsKey($key)) {
    $seen[$key] = $true
    Add-Line "- **$($proc.ProcessName)** (PID $($c.OwningProcess)) -> ``$($c.RemoteAddress):$($c.RemotePort)``"
  }
}

$Lines | Set-Content -Path $ReportPath -Encoding UTF8
Write-Host "`nReporte guardado en: $ReportPath" -ForegroundColor Green
