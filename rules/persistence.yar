rule Persistence_Indicators
{
    meta:
        description = "Registry run keys, scheduled tasks and startup persistence"
        attack      = "T1547"
        severity    = "MEDIUM"
        author      = "Dhakshitha Deivanai"
    strings:
        $r1 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run"     ascii wide nocase
        $r2 = "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce" ascii wide nocase
        $r3 = "schtasks"                                              ascii wide nocase
        $r4 = "\\Start Menu\\Programs\\Startup"                       ascii wide nocase
    condition:
        any of them
}
