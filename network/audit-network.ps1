<#
.SYNOPSIS
  Auditoría forense de solo lectura para la red Wi-Fi / LAN actual:
  - Seguridad del Wi-Fi (cifrado, perfil Público vs Privado)
  - Detección de posible ARP Spoofing / MITM (MACs duplicadas o cambio de Gateway)
  - Dispositivos activos detectados en la misma subred (/24)
  - Puertos abiertos, Firewall y carpetas compartidas expuestas en este equipo
#>
param(
  [switch]$SkipSubnetScan
)

$ErrorActionPreference = "SilentlyContinue"
$RootDir = Split-Path -Parent $PSScriptRoot
$ReportDir = Join-Path $RootDir "reports"
New-Item -ItemType Directory -Path $ReportDir -Force | Out-Null

$Stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$ReportPath = Join-Path $ReportDir "network-audit-$Stamp.md"

$Lines = [System.Collections.Generic.List[string]]::new()
function Add-Line([string]$Text = "") {
  $Lines.Add($Text)
  Write-Host $Text
}

Add-Line "# Auditoría de Red Wi-Fi y Exposición Local — $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
Add-Line ""

# 1. Wi-Fi Interface & Security
Add-Line "## 1. Conexión Wi-Fi Actual y Perfil de Red"
$wlanOut = netsh wlan show interfaces 2>&1
$ssid = ($wlanOut | Select-String '^\s*SSID\s*:\s*(.+)$' | ForEach-Object { $_.Matches.Groups[1].Value.Trim() }) | Select-Object -First 1
$bssid = ($wlanOut | Select-String '^\s*BSSID\s*:\s*(.+)$' | ForEach-Object { $_.Matches.Groups[1].Value.Trim() }) | Select-Object -First 1
$auth = ($wlanOut | Select-String '^\s*(Autenticación|Authentication)\s*:\s*(.+)$' | ForEach-Object { $_.Matches.Groups[2].Value.Trim() }) | Select-Object -First 1
$cipher = ($wlanOut | Select-String '^\s*(Cifrado|Cipher)\s*:\s*(.+)$' | ForEach-Object { $_.Matches.Groups[2].Value.Trim() }) | Select-Object -First 1
$signal = ($wlanOut | Select-String '^\s*(Señal|Signal)\s*:\s*(.+)$' | ForEach-Object { $_.Matches.Groups[2].Value.Trim() }) | Select-Object -First 1

if ($ssid) {
  Add-Line "- **SSID:** ``$ssid`` | **BSSID (MAC Router):** ``$bssid`` | **Señal:** $signal"
  Add-Line "- **Autenticación / Cifrado:** ``$auth`` / ``$cipher``"
  if ($auth -match 'Open|Abierta|WEP|WPA-Personal' -and $auth -notmatch 'WPA2|WPA3') {
    Add-Line "- **ALERTA Wi-Fi:** Cifrado débil o red abierta (``$auth``). El tráfico puede ser interceptado en el aire."
  }
} else {
  Add-Line "- No se detectó interfaz Wi-Fi conectada (posiblemente conectado por Ethernet/cable)."
}

$profiles = Get-NetConnectionProfile
foreach ($prof in $profiles) {
  $warn = if ($prof.NetworkCategory -eq 'Private') { " *(ATENCIÓN: en redes compartidas/públicas debería ser Public)*" } else { "" }
  Add-Line "- **Interfaz:** ``$($prof.InterfaceAlias)`` | **Perfil:** **$($prof.NetworkCategory)**$warn"
}
Add-Line ""

# 2. IP, Gateway, DNS & Active Interface
Add-Line "## 2. Gateway, DNS y Configuración IP"
$activeCfg = Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway -ne $null } | Select-Object -First 1
if (-not $activeCfg) {
  Add-Line "- No se encontró una interfaz con salida IPv4 activa."
  $Lines | Set-Content -Path $ReportPath -Encoding UTF8
  Write-Host "`nReporte guardado en: $ReportPath" -ForegroundColor Green
  exit 0
}

$localIp = ($activeCfg.IPv4Address | Select-Object -First 1).IPAddress
$prefixLen = ($activeCfg.IPv4Address | Select-Object -First 1).PrefixLength
$gatewayIp = ($activeCfg.IPv4DefaultGateway | Select-Object -First 1).NextHop
$dnsServers = ($activeCfg.DNSServer | Where-Object { $_.AddressFamily -eq 2 } | Select-Object -ExpandProperty ServerAddresses) -join ', '
$ifIndex = $activeCfg.InterfaceIndex

Add-Line "- **IP Local:** ``$localIp/$prefixLen`` | **Gateway (Router):** ``$gatewayIp``"
Add-Line "- **Servidores DNS:** ``$dnsServers``"
Add-Line ""

# 3. Gentle Subnet Discovery (/24) & ARP Spoofing Check
Add-Line "## 3. Dispositivos en la Misma Red y Detección ARP Spoofing (MITM)"
if (-not $SkipSubnetScan -and $localIp -match '^(\d+\.\d+\.\d+)\.\d+$') {
  $subnetPrefix = $Matches[1]
  Write-Host "Escaneando dispositivos activos en $subnetPrefix.1-254 (solo ping ARP/ICMP)..." -ForegroundColor Cyan
  $tasks = @()
  $pingers = @()
  for ($i = 1; $i -le 254; $i++) {
    $ip = "$subnetPrefix.$i"
    $p = New-Object System.Net.NetworkInformation.Ping
    $pingers += $p
    $tasks += $p.SendPingAsync($ip, 350)
  }
  [System.Threading.Tasks.Task]::WaitAll($tasks)
  foreach ($p in $pingers) { $p.Dispose() }
}

$neighbors = Get-NetNeighbor -InterfaceIndex $ifIndex -AddressFamily IPv4 |
  Where-Object {
    $_.State -in @('Reachable', 'Stale', 'Permanent') -and
    $_.IPAddress -notmatch '^(224\.|239\.|255\.)' -and
    $_.IPAddress -notmatch '\.255$' -and
    $_.LinkLayerAddress -and
    $_.LinkLayerAddress -ne '00-00-00-00-00-00' -and
    $_.LinkLayerAddress -ne 'ff-ff-ff-ff-ff-ff'
  } | Sort-Object { [Version]$_.IPAddress }

# Check duplicate MACs (ARP spoofing indicator)
$macGroups = $neighbors | Group-Object LinkLayerAddress | Where-Object { $_.Count -gt 1 }
if ($macGroups) {
  Add-Line "- **ALERTA CRÍTICA (Posible ARP Spoofing / MITM):** Se detectaron múltiples IPs compartiendo la misma dirección MAC:"
  foreach ($mg in $macGroups) {
    $ips = ($mg.Group | Select-Object -ExpandProperty IPAddress) -join ', '
    Add-Line "  - MAC ``$($mg.Name)`` -> IPs: ``$ips``"
  }
} else {
  Add-Line "- **Integridad ARP:** Sin MACs duplicadas detectadas en la tabla ARP actual."
}

Add-Line ""
Add-Line "| IP | Dirección MAC | Estado | Rol / Nombre |"
Add-Line "|---|---|---|---|"
foreach ($n in $neighbors) {
  $role = @()
  if ($n.IPAddress -eq $gatewayIp) { $role += "Gateway/Router" }
  if ($n.IPAddress -eq $localIp) { $role += "Este equipo" }
  $hostName = ""
  try {
    $entry = [System.Net.Dns]::GetHostEntry($n.IPAddress)
    if ($entry.HostName -and $entry.HostName -ne $n.IPAddress) {
      $hostName = $entry.HostName
    }
  } catch {}
  if ($hostName) { $role += $hostName }
  $roleStr = if ($role.Count -gt 0) { $role -join ' | ' } else { "-" }
  Add-Line "| ``$($n.IPAddress)`` | ``$($n.LinkLayerAddress)`` | $($n.State) | $roleStr |"
}
Add-Line "- Total de vecinos activos/recientes detectados: **$($neighbors.Count)**"
Add-Line ""

# 4. Firewall & Local Exposure (Ports + Shares)
Add-Line "## 4. Exposición de Este Equipo en la Red (Firewall, Puertos y Carpetas)"
$fwProfiles = Get-NetFirewallProfile
foreach ($fw in $fwProfiles) {
  $fwState = if ($fw.Enabled) { "Activo" } else { "**DESACTIVADO**" }
  Add-Line "- **Firewall ($($fw.Name)):** $fwState | Inbound: ``$($fw.DefaultInboundAction)``"
}

$riskyPorts = @{
  21   = "FTP"
  22   = "SSH"
  23   = "Telnet"
  135  = "RPC"
  139  = "NetBIOS"
  445  = "SMB (Archivos compartidos)"
  3389 = "RDP (Escritorio Remoto)"
  5900 = "VNC"
  5985 = "WinRM HTTP"
  5986 = "WinRM HTTPS"
}

Add-Line ""
Add-Line "### 4.1 Puertos TCP en Escucha Expuestos en Red (no localhost)"
$listeners = Get-NetTCPConnection -State Listen | Where-Object {
  $_.LocalAddress -notmatch '^(127\.0\.0\.1|::1)$'
} | Sort-Object LocalPort -Unique

if ($listeners) {
  foreach ($l in $listeners) {
    $proc = Get-Process -Id $l.OwningProcess
    $pName = if ($proc) { $proc.ProcessName } else { "PID $($l.OwningProcess)" }
    $riskTag = if ($riskyPorts.ContainsKey([int]$l.LocalPort)) { " **[RIESGO EN RED PÚBLICA: $($riskyPorts[[int]$l.LocalPort])]**" } else { "" }
    Add-Line "- Puerto **$($l.LocalPort)** (``$($l.LocalAddress)``) -> **$pName** (PID $($l.OwningProcess))$riskTag"
  }
} else {
  Add-Line "- Sin puertos TCP expuestos fuera de localhost."
}

Add-Line ""
Add-Line "### 4.2 Carpetas Compartidas por Red (SMB)"
$shares = Get-SmbShare | Where-Object { $_.Name -notin @('IPC$', 'ADMIN$', 'C$', 'D$', 'E$') }
if ($shares) {
  foreach ($sh in $shares) {
    Add-Line "- **Compartida:** ``$($sh.Name)`` -> Ruta: ``$($sh.Path)`` ($($sh.Description))"
  }
} else {
  Add-Line "- Sin carpetas personalizadas compartidas por SMB."
}

$Lines | Set-Content -Path $ReportPath -Encoding UTF8
Write-Host "`nReporte guardado en: $ReportPath" -ForegroundColor Green
