rule DNS_Tunneling_Indicators
{
    meta:
        author = "Akhil Reddy"
        date = "2026-12-09"
        description = "Detects DNS tunneling tool indicators and abnormally long encoded DNS labels in log or capture text"
        mitre_attack = "T1071.004, T1048.003"
        severity = "high"

    strings:
        $dnscat = "dnscat" ascii nocase
        $iodine = "iodine" ascii nocase
        $dns2tcp = "dns2tcp" ascii nocase
        $ozyman = "OzymanDNS" ascii nocase
        $heyoka = "Heyoka" ascii nocase
        // Long encoded subdomain label (50+ base32/base64 characters before a dot)
        $long_label = /[a-zA-Z0-9]{50,}\./ ascii
        $txt_exfil = "TXT record" ascii nocase

    condition:
        2 of them
}
