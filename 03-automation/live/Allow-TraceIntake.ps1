param(
  [Parameter(Mandatory=$true)][System.Net.IPAddress]$LenovoIp,
  [Parameter(Mandatory=$true)][System.Net.IPAddress[]]$AsusIp
)

$ErrorActionPreference = 'Stop'
if ($LenovoIp.AddressFamily -ne 'InterNetwork' -or ($AsusIp | Where-Object { $_.AddressFamily -ne 'InterNetwork' -or $LenovoIp.Equals($_) })) {
  throw 'Supply the Lenovo and ASUS Windows Wi-Fi IPv4 addresses.'
}
$traceAdapter = Get-NetIPAddress -IPAddress $LenovoIp.IPAddressToString -AddressFamily IPv4
$traceNode = (Get-Command node.exe -ErrorAction Stop).Source
$traceRule = @{
  Name = 'TRACE-SOC-Live-Intake'
  DisplayName = 'TRACE-SOC HTTPS alert intake'
  Direction = 'Inbound'
  Protocol = 'TCP'
  LocalAddress = $LenovoIp.IPAddressToString
  RemoteAddress = $AsusIp.IPAddressToString
  LocalPort = 5690
  InterfaceAlias = $traceAdapter.InterfaceAlias
  Program = $traceNode
  Action = 'Allow'
  Enabled = 'True'
  Profile = 'Any'
}
if (Get-NetFirewallRule -Name $traceRule.Name -ErrorAction SilentlyContinue) {
  $traceRule.Remove('DisplayName')
  Set-NetFirewallRule @traceRule
} else {
  New-NetFirewallRule @traceRule | Out-Null
}
Write-Output "Allowed ASUS addresses $($AsusIp -join ', ') to reach Lenovo $LenovoIp on TCP 5690."
