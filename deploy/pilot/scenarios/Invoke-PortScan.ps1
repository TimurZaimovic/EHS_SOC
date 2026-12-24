<#
.SYNOPSIS
  Scenario 2 (port scan): TCP connect scan of one host from this machine, nothing installed.
.DESCRIPTION
  Opens a TCP connection to each port in -Ports (default 1-1024), -Parallel at a time, with a
  short timeout, and closes it at once. No data is sent. Scan only hosts the owner has approved.
  Expected: an IDS alert (Suricata via Wazuh) with this machine as source, and a KITSUNE finding
  of high. Detection depends on the target's traffic reaching the SOC-02 mirror. See README.md.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Invoke-PortScan.ps1 -Target 10.50.30.211
#>
param(
  [Parameter(Mandatory)][string]$Target,
  [int[]]$Ports = (1..1024),
  [ValidateRange(1, 100)][int]$Parallel = 50,
  [ValidateRange(100, 3000)][int]$TimeoutMs = 400
)
$start = (Get-Date).ToUniversalTime()
$open = New-Object System.Collections.Generic.List[int]
for ($i = 0; $i -lt $Ports.Count; $i += $Parallel) {
  $batch = $Ports[$i..([Math]::Min($i + $Parallel, $Ports.Count) - 1)]
  $conns = foreach ($p in $batch) {
    $c = New-Object System.Net.Sockets.TcpClient
    [pscustomobject]@{ Port = $p; Client = $c; Task = $c.ConnectAsync($Target, $p) }
  }
  try { [void][System.Threading.Tasks.Task]::WaitAll([System.Threading.Tasks.Task[]]$conns.Task, $TimeoutMs) } catch { }
  foreach ($x in $conns) {
    if ($x.Task.Status -eq 'RanToCompletion' -and $x.Client.Connected) { $open.Add($x.Port) }
    $x.Client.Close()
  }
}
"Scanned {0} ports on {1}, started {2:HH:mm:ss} UTC, {3:N0} s. Open: {4}" -f $Ports.Count, $Target, $start,
  ((Get-Date).ToUniversalTime() - $start).TotalSeconds, ($(if ($open.Count) { $open -join ', ' } else { 'none' }))
$me = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -like '10.50.30.*' } | Select-Object -First 1).IPAddress
"Check on SOC-04 in 2-3 minutes:"
"  sudo ~/pilot/scenarios/check.sh --minutes 15 --ip $me --min-severity high"
