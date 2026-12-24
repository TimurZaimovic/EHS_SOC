<#
.SYNOPSIS
  Scenario 3 (mass rename, ransomware-like): renames every file in one test folder, reversibly.
.DESCRIPTION
  Run ON the monitored server, in a folder watched by FIM (cloud-production: E:\Test Timur*).
  Each run toggles the extension ".ehstest": run once to add it, again to remove it. File
  contents are never read or changed. Refuses folders outside -AllowedRoot and folders with
  more than 2,000 files.
  Expected: rule 100511 "possible ransomware" (level 12, high) within seconds, and a KITSUNE
  finding of high or critical. See README.md.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Invoke-MassRename.ps1 -Path 'E:\Test Timur ya SOC'
#>
param(
  [Parameter(Mandatory)][string]$Path,
  [string]$AllowedRoot = 'E:\Test Timur'
)
$full = (Resolve-Path -LiteralPath $Path -ErrorAction Stop).ProviderPath
if (-not $full.StartsWith($AllowedRoot, [StringComparison]::OrdinalIgnoreCase)) {
  throw "Refusing: $full is not under $AllowedRoot"
}
$files = @(Get-ChildItem -LiteralPath $full -File -Recurse)
if ($files.Count -lt 60) { throw "Only $($files.Count) files; rule 100511 needs 50+ changes in 60 s" }
if ($files.Count -gt 2000) { throw "Refusing: $($files.Count) files (limit 2,000)" }
$start = (Get-Date).ToUniversalTime()
$adding = -not ($files | Where-Object { $_.Name.EndsWith('.ehstest') })
foreach ($f in $files) {
  $new = if ($adding) { $f.Name + '.ehstest' } elseif ($f.Name.EndsWith('.ehstest')) { $f.Name.Substring(0, $f.Name.Length - 8) } else { $null }
  if ($new) { Rename-Item -LiteralPath $f.FullName -NewName $new }
}
"{0} {1} files in {2}, started {3:HH:mm:ss} UTC" -f ($(if ($adding) { 'Renamed (added .ehstest)' } else { 'Renamed back' })), $files.Count, $full, $start
"Check on SOC-04 in 2-3 minutes:"
"  sudo ~/pilot/scenarios/check.sh --minutes 15 --host $env:COMPUTERNAME --rule 100511 --min-severity high"
