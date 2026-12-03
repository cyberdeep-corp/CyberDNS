param(
    [Parameter(Mandatory=$true)]
    [ValidateSet("on", "off")]
    [string]$Mode
)

$Loopback = "Loopback Pseudo-Interface 1"

if ($Mode -eq "on") {
    Write-Host "[*] Binding 127.0.1.0 - 127.0.255.0 loopback aliases..." -ForegroundColor Cyan
    netsh interface ipv4 add address $Loopback 127.0.1.2 255.255.0.0 2>$null
    1..255 | ForEach-Object {
        netsh interface ipv4 add address $Loopback "127.0.$_.1" 255.255.0.0 2>$null
    }

    Add-DnsClientNrptRule -Namespace ".cnet" -NameServers @("127.0.1.1", "127.0.1.2")
    Clear-DnsClientCache
    Write-Host "[+] Enabled 127.0.1.0-127.0.255.0 range and .cnet DNS (127.0.1.1, 127.0.1.2)" -ForegroundColor Green
}
elseif ($Mode -eq "off") {
    Write-Host "[*] Removing .cnet DNS rules and 127.0.1.0 - 127.0.255.0 aliases..." -ForegroundColor Yellow
    Get-DnsClientNrptRule | Where-Object { $_.Namespace -eq ".cnet" } | Remove-DnsClientNrptRule -Force

    Get-NetIPAddress -InterfaceAlias $Loopback -AddressFamily IPv4 |
        Where-Object { $_.IPAddress -match '^127\.0\.([1-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])\.' } |
        ForEach-Object {
            netsh interface ipv4 delete address $Loopback $_.IPAddress 2>$null
        }

    Clear-DnsClientCache
    Write-Host "[-] Cleaned up 127.0.1.0-127.0.255.0 and restored default DNS" -ForegroundColor Green
}
