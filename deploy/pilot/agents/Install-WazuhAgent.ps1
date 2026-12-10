<#
.SYNOPSIS
  Install a pinned Wazuh 4.14 agent on Windows and import its unique client key.
.DESCRIPTION
  The key comes from soc-01-wazuh/register-agent.sh (pilot) or the EHS enrollment API (later).
  No shared enrollment password is used; the manager's 1515/TCP enrollment port is closed.
  Run in an elevated PowerShell. The key is read as a SecureString and never written to disk
  by this script.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Install-WazuhAgent.ps1 -Manager ehs-soc-01.ehs.local
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)][string]$Manager,
  [string]$Version = "4.14.11"
)
$ErrorActionPreference = "Stop"

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
      [Security.Principal.WindowsBuiltInRole]::Administrator)) { throw "Run as Administrator." }

$secure = Read-Host "Client key for this agent" -AsSecureString
$key = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure))
if ([string]::IsNullOrWhiteSpace($key)) { throw "Empty key." }

$msi = Join-Path $env:TEMP "wazuh-agent-$Version-1.msi"
Invoke-WebRequest -UseBasicParsing -Uri "https://packages.wazuh.com/4.x/windows/wazuh-agent-$Version-1.msi" -OutFile $msi

# Optional: verify the MSI signature before installing.
$sig = Get-AuthenticodeSignature $msi
if ($sig.Status -ne "Valid") { throw "MSI signature is not valid: $($sig.Status)" }

Start-Process msiexec.exe -Wait -ArgumentList "/i `"$msi`" /q WAZUH_MANAGER=`"$Manager`""

$dir = "${env:ProgramFiles(x86)}\ossec-agent"
$conf = Join-Path $dir "ossec.conf"
$xml = Get-Content $conf -Raw
if ($xml -notmatch "<enrollment>") {
  $xml = $xml -replace "</client>", "  <enrollment>`r`n      <enabled>no</enabled>`r`n    </enrollment>`r`n  </client>"
} else {
  $xml = [regex]::Replace($xml, "(?s)(<enrollment>.*?<enabled>)\s*\w+\s*(</enabled>)", '${1}no${2}')
}
# Write UTF-8 *without* a byte-order mark: Windows PowerShell 5.1's "-Encoding UTF8" adds one,
# and the agent's XML parser does not accept it at the start of ossec.conf.
[IO.File]::WriteAllText($conf, $xml, (New-Object Text.UTF8Encoding $false))

# Import the per-agent key
"y" | & (Join-Path $dir "manage_agents.exe") -i $key | Out-Null
Remove-Variable key, secure

Start-Service WazuhSvc
Start-Sleep 5
Get-Service WazuhSvc | Format-Table Name, Status
Write-Host "Wazuh agent $Version installed; manager $Manager (1514/TCP)."
