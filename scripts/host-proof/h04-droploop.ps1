$ErrorActionPreference = 'Stop'
$dir = 'C:\ProgramData\HyperV-Mcp'
$stop = "$dir\drop-stop"
if (Test-Path $stop) { Remove-Item $stop -Force }
$src = @'
using System;
using System.Runtime.InteropServices;
public class WDL {
  [StructLayout(LayoutKind.Sequential)]
  public struct Addr { public ulong Ts; public uint A; public uint B; [MarshalAs(UnmanagedType.ByValArray,SizeConst=64)] public byte[] C; }
  [DllImport(@"C:\ProgramData\HyperV-Mcp\WinDivert.dll",SetLastError=true)]
  public static extern IntPtr WinDivertOpen(string filter,int layer,short prio,uint flags);
  [DllImport(@"C:\ProgramData\HyperV-Mcp\WinDivert.dll")]
  public static extern bool WinDivertRecv(IntPtr h,byte[] pkt,uint len,ref Addr addr,ref long flags);
  [DllImport(@"C:\ProgramData\HyperV-Mcp\WinDivert.dll")]
  public static extern bool WinDivertSend(IntPtr h,byte[] pkt,uint len,ref Addr addr,ref long flags);
  [DllImport(@"C:\ProgramData\HyperV-Mcp\WinDivert.dll")]
  public static extern bool WinDivertClose(IntPtr h);
  [DllImport(@"C:\ProgramData\HyperV-Mcp\WinDivert.dll")]
  public static extern bool WinDivertShutdown(IntPtr h,int how);
}
'@
Add-Type -TypeDefinition $src
$h = [WDL]::WinDivertOpen('tcp.DstPort == 17001 or tcp.SrcPort == 17001', 0, 0, 0)
if ($h -eq [IntPtr]::Zero -or $h -eq [IntPtr]::new(-1)) { exit 2 }
Set-Content -Path "$dir\drop-alive" -Value $PID
$buf = New-Object byte[] 65536
$addr = New-Object WDL+Addr
$addr.C = New-Object byte[] 64
$flags = 0L
while ($true) {
  if (Test-Path $stop) { break }
  $got = [WDL]::WinDivertRecv($h, $buf, 65536, [ref]$addr, [ref]$flags)
  if ($got) { [IO.File]::WriteAllText("$dir\drop-heartbeat", [DateTime]::UtcNow.ToString('o')) }
  Set-Content -Path "$dir\drop-alive" -Value $PID
}
[void][WDL]::WinDivertShutdown($h, 0)
[void][WDL]::WinDivertClose($h)
Remove-Item "$dir\drop-alive" -ErrorAction SilentlyContinue