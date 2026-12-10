rule CredDumping_Tools
{
    meta:
        author = "Akhil Reddy"
        date = "2026-12-09"
        description = "Detects credential-dumping tool strings (Mimikatz, LSASS access, NTDS extraction) in files or memory dumps"
        mitre_attack = "T1003.001, T1003.003"
        severity = "high"

    strings:
        $mimikatz = "mimikatz" ascii nocase
        $sekurlsa = "sekurlsa::logonpasswords" ascii nocase
        $lsass = "lsass" ascii nocase
        $ntds = "ntds.dit" ascii nocase
        $vssadmin = "vssadmin" ascii nocase
        $dpapi = "dpapi::" ascii nocase
        $vault = "vault::cred" ascii nocase
        $golden = "kerberos::golden" ascii nocase
        $dcsync = "lsadump::dcsync" ascii nocase

    condition:
        2 of them
}
