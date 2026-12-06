rule Suspicious_PowerShell_Download_Cradle
{
    meta:
        description = "PowerShell that downloads remote content and executes or hides"
        author = "YOUR NAME"
        reference = "MITRE ATT&CK T1059.001, T1105"
        severity = "medium"
        date = "2025-01-01"
    strings:
        $ps     = "powershell" nocase
        $dl     = /Invoke-WebRequest|DownloadString|DownloadFile|Net\.WebClient|Invoke-Expression|\bIEX\b/ nocase
        $stealth = /-w(indowstyle)?\s+hidden|-nop|-noprofile|-enc(odedcommand)?/ nocase
        $bypass  = /-exec(utionpolicy)?\s+bypass|Unblock-File/ nocase
    condition:
        $ps and $dl and 1 of ($stealth, $bypass)
}