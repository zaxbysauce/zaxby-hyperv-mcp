$port = 17001
$dir = 'C:\ProgramData\HyperV-Mcp'
$l = $null
for ($i = 0; $i -lt 40; $i++) {
  try {
    $l = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Any, $port)
    $l.ExclusiveAddressUse = $false
    $l.Start()
    break
  } catch {
    Start-Sleep -Milliseconds 500
    $l = $null
  }
}
if ($null -eq $l) { exit 1 }
Set-Content -Path "$dir\echo-alive" -Value $PID
while ($true) {
  try {
    $c = $l.AcceptTcpClient()
    try {
      $s = $c.GetStream()
      $b = New-Object byte[] 64
      [void]$s.Read($b, 0, 64)
      [void]$s.Write([Text.Encoding]::ASCII.GetBytes('ok'), 0, 2)
      $c.Close()
    } catch {}
  } catch {}
}