rule Suspicious_Command_Execution
{
    meta:
        description = "Indicators of shell/command execution or scripting host abuse"
        attack      = "T1059"
        severity    = "MEDIUM"
        author      = "Dhakshitha Deivanai"
    strings:
        $c1 = "cmd.exe /c"        ascii wide nocase
        $c2 = "powershell -enc"   ascii wide nocase
        $c3 = "powershell -nop"   ascii wide nocase
        $c4 = "WScript.Shell"     ascii wide
        $c5 = "CreateProcess"     ascii wide
    condition:
        any of them
}
