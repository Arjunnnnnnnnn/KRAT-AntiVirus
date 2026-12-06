rule Defense_Evasion_Commands
{
    meta:
        description = "Commands that disable Windows security features"
        author = "YOUR NAME"
        reference = "MITRE ATT&CK T1562.001, T1562.004"
        severity = "high"
        date = "2025-01-01"
    strings:
        $mp    = /Set-MpPreference\s+.*Disable(RealtimeMonitoring|BehaviorMonitoring|IOAVProtection)/ nocase
        $fw    = /netsh\s+advfirewall\s+set\s+.*\s+(off|disable)/ nocase
        $def   = /sc\s+(config|stop)\s+WinDefend/ nocase
    condition:
        any of them
}