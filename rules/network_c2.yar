rule Network_C2_Indicators
{
    meta:
        description = "Networking APIs and hardcoded IP URLs suggesting C2/download"
        attack      = "T1071"
        severity    = "MEDIUM"
        author      = "Dhakshitha Deivanai"
    strings:
        $n1 = "InternetOpenUrlA"   ascii wide
        $n2 = "URLDownloadToFile"  ascii wide
        $n3 = "WinHttpConnect"     ascii wide
        $n4 = "InternetReadFile"   ascii wide
        $ip = /https?:\/\/[0-9]{1,3}(\.[0-9]{1,3}){3}/ ascii
    condition:
        any of them
}
