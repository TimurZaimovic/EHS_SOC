<#
.SYNOPSIS
  Build an offline Windows agent bundle for one Wazuh group (e.g. cloud-production).
.DESCRIPTION
  Downloads the pinned Wazuh agent MSI once, checks its Authenticode signature, and writes a
  folder with the MSI, Install-WazuhAgent.ps1 and Install.cmd preset to the manager address.
  Copy the folder to each server and run Install.cmd as Administrator; it asks for that
  server's client key (from register-agent.sh <name> <group> on EHS-SOC-01).
  The bundle holds no secrets: every server gets its own key at install time.
.EXAMPLE
  .\New-AgentBundle.ps1 -Group cloud-production -Manager 217.75.199.54 -Port 1514 -OutDir C:\Claude\agent-bundles
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9._-]{1,64}$')][string]$Group,
  [Parameter(Mandatory)][string]$Manager,
  [Parameter(Mandatory)][string]$OutDir,
  [ValidateRange(1, 65535)][int]$Port = 1514,
  [string]$Version = "4.14.11"
)
$ErrorActionPreference = "Stop"

$dest = Join-Path $OutDir "ehs-soc-agent-$Group"
New-Item -ItemType Directory -Force $dest | Out-Null

$msiName = "wazuh-agent-$Version-1.msi"
$msi = Join-Path $dest $msiName
if (-not (Test-Path $msi)) {
  Invoke-WebRequest -UseBasicParsing -Uri "https://packages.wazuh.com/4.x/windows/$msiName" -OutFile $msi
}
$sig = Get-AuthenticodeSignature $msi
if ($sig.Status -ne "Valid") { Remove-Item $msi; throw "MSI signature is not valid: $($sig.Status)" }

Copy-Item (Join-Path $PSScriptRoot "Install-WazuhAgent.ps1") $dest -Force

$cmd = @"
@echo off
rem EHS SOC agent - group $Group - manager ${Manager}:$Port
rem Run as Administrator. You will be asked for this server's client key.
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Install-WazuhAgent.ps1" -Manager $Manager -Port $Port -Version $Version -MsiPath "%~dp0$msiName"
pause
"@
[IO.File]::WriteAllText((Join-Path $dest "Install.cmd"), ($cmd -replace "`r?`n", "`r`n"), (New-Object Text.ASCIIEncoding))

$readme = @"
EHS SOC agent bundle
Group:   $Group  (assigned on the manager at registration)
Manager: ${Manager}:$Port/TCP
Agent:   Wazuh $Version, shown in Windows as "EHS SOC Agent" (service WazuhSvc)

1. On EHS-SOC-01: sudo ~/pilot/soc-01-wazuh/register-agent.sh <server-name> $Group
   The printed client_key is a secret: copy it straight into step 3, never into mail or chat.
2. Copy this folder to the server.
3. Right-click Install.cmd > Run as administrator, paste the key when asked.
4. Check the agent is Active in Wazuh (Agents, group $Group).

MSI SHA-256: $((Get-FileHash $msi -Algorithm SHA256).Hash)
MSI signer:  $($sig.SignerCertificate.Subject)
"@
[IO.File]::WriteAllText((Join-Path $dest "README.txt"), ($readme -replace "`r?`n", "`r`n"), (New-Object Text.UTF8Encoding $false))

Get-ChildItem $dest | Format-Table Name, Length
Write-Host "Bundle ready: $dest"
