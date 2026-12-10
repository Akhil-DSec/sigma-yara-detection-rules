rule Suspicious_PowerShell
{
    meta:
        author = "Akhil Reddy"
        date = "2026-12-09"
        description = "Detects suspicious PowerShell patterns: encoded commands, download cradles, and execution-policy bypass"
        mitre_attack = "T1059.001, T1140"
        severity = "high"

    strings:
        $iex = "IEX(" ascii nocase
        $invoke_expr = "Invoke-Expression" ascii nocase
        $download_string = "DownloadString" ascii nocase
        $b64 = "FromBase64String" ascii nocase
        $enc = "-EncodedCommand" ascii nocase
        $bypass = "-ExecutionPolicy Bypass" ascii nocase
        $webclient = "Net.WebClient" ascii nocase
        $hidden = "-WindowStyle Hidden" ascii nocase

    condition:
        2 of them
}
