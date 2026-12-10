# Benign admin script - synthetic lab sample.
# Daily service health check, written by the lab admin. No download cradles,
# no encoded commands, no bypass flags.

$services = @("Spooler", "WinRM", "BITS")
foreach ($name in $services) {
    $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
    if ($null -eq $svc) {
        Write-Host "Service $name not found"
        continue
    }
    Write-Host "$name : $($svc.Status)"
}

$topCpu = Get-Process | Sort-Object CPU -Descending | Select-Object -First 5 Name, CPU, Id
$topCpu | Export-Csv -Path "C:\LabReports\top-cpu.csv" -NoTypeInformation
Write-Host "Report written to C:\LabReports\top-cpu.csv"
