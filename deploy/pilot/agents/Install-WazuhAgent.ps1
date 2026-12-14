<#
.SYNOPSIS
  Install a pinned Wazuh 4.14 agent on Windows, import its unique client key and show it
  in Windows as "EHS SOC Agent".
.DESCRIPTION
  The key comes from soc-01-wazuh/register-agent.sh (pilot) or the EHS enrollment API (later).
  The agent's group (e.g. ehs-internal-pilot, cloud-production) is set on the manager when the
  agent is registered; nothing on the endpoint chooses it.
  No shared enrollment password is used; the manager's 1515/TCP enrollment port is closed.
  Run in an elevated PowerShell. The key is read as a SecureString and never written to disk
  by this script.

  The Windows service keeps its internal name WazuhSvc (upgrades and Wazuh tooling depend on
  it); only its display name and description change. A Wazuh MSI upgrade can put the old
  display name back: run this script again with -RenameOnly afterwards.
.PARAMETER MsiPath
  Install from a local MSI (offline bundle, see New-AgentBundle.ps1) instead of downloading.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Install-WazuhAgent.ps1 -Manager ehs-soc-01.ehs.local
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Install-WazuhAgent.ps1 -Manager 217.75.199.54 -Port 1514 -MsiPath .\wazuh-agent-4.14.11-1.msi
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Install-WazuhAgent.ps1 -RenameOnly
#>
[CmdletBinding(DefaultParameterSetName = "Install")]
param(
  [Parameter(Mandatory, ParameterSetName = "Install")][string]$Manager,
  [Parameter(ParameterSetName = "Install")][ValidateRange(1, 65535)][int]$Port = 1514,
  [Parameter(ParameterSetName = "Install")][string]$Version = "4.14.11",
  [Parameter(ParameterSetName = "Install")][string]$MsiPath,
  [Parameter(Mandatory, ParameterSetName = "Rename")][switch]$RenameOnly,
  [string]$DisplayName = "EHS SOC Agent",
  [string]$Description = "EHS Security Center endpoint agent (Wazuh)"
)
$ErrorActionPreference = "Stop"

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
      [Security.Principal.WindowsBuiltInRole]::Administrator)) { throw "Run as Administrator." }

function Set-EhsServiceName {
  Set-Service -Name WazuhSvc -DisplayName $DisplayName -Description $Description
  Get-CimInstance Win32_Service -Filter "Name='WazuhSvc'" | Format-Table Name, DisplayName, State, StartMode
}

if ($RenameOnly) { Set-EhsServiceName; return }

# Fail early if the manager's agent port is not reachable (VPN, firewall, ufw on SOC-01).
$probe = Test-NetConnection -ComputerName $Manager -Port $Port -WarningAction SilentlyContinue
if (-not $probe.TcpTestSucceeded) {
  throw "Cannot reach $Manager on $Port/TCP. Check the VPN tunnel, the Firebox policy and ufw on EHS-SOC-01."
}

if ($MsiPath) {
  $msi = (Resolve-Path $MsiPath).Path
} else {
  $msi = Join-Path $env:TEMP "wazuh-agent-$Version-1.msi"
  Invoke-WebRequest -UseBasicParsing -Uri "https://packages.wazuh.com/4.x/windows/wazuh-agent-$Version-1.msi" -OutFile $msi
}

$sig = Get-AuthenticodeSignature $msi
if ($sig.Status -ne "Valid") { throw "MSI signature is not valid: $($sig.Status)" }

$secure = Read-Host "Client key for this agent" -AsSecureString
$key = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure))
if ([string]::IsNullOrWhiteSpace($key)) { throw "Empty key." }

$p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList "/i `"$msi`" /q WAZUH_MANAGER=`"$Manager`" WAZUH_MANAGER_PORT=`"$Port`""
if ($p.ExitCode -notin 0, 3010) { throw "msiexec failed with exit code $($p.ExitCode)" }

$dir = "${env:ProgramFiles(x86)}\ossec-agent"
$conf = Join-Path $dir "ossec.conf"
$xml = Get-Content $conf -Raw
if ($xml -notmatch "<enrollment>") {
  $xml = $xml -replace "</client>", "  <enrollment>`r`n      <enabled>no</enabled>`r`n    </enrollment>`r`n  </client>"
} else {
  $xml = [regex]::Replace($xml, "(?s)(<enrollment>.*?<enabled>)\s*\w+\s*(</enabled>)", '${1}no${2}')
}
# Make sure the agent uses the right manager port (a NAT rule may map e.g. 15149 -> 1514).
$xml = [regex]::Replace($xml, "(?s)(<server>.*?<port>)\s*\d+\s*(</port>)", "`${1}$Port`${2}")
# Write UTF-8 *without* a byte-order mark: Windows PowerShell 5.1's "-Encoding UTF8" adds one,
# and the agent's XML parser does not accept it at the start of ossec.conf.
[IO.File]::WriteAllText($conf, $xml, (New-Object Text.UTF8Encoding $false))

# Import the per-agent key
"y" | & (Join-Path $dir "manage_agents.exe") -i $key | Out-Null
Remove-Variable key, secure

Set-EhsServiceName
Start-Service WazuhSvc
Start-Sleep 5
Get-Service WazuhSvc | Format-Table Name, DisplayName, Status
Write-Host "Wazuh agent $Version installed as '$DisplayName'; manager ${Manager}:$Port/TCP."
