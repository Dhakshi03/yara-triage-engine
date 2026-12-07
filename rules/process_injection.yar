rule Process_Injection_APIs
{
    meta:
        description = "API names associated with process injection / hollowing"
        attack      = "T1055"
        severity    = "HIGH"
        author      = "Dhakshitha Deivanai"
    strings:
        $a1 = "VirtualAllocEx"        ascii wide
        $a2 = "WriteProcessMemory"    ascii wide
        $a3 = "CreateRemoteThread"    ascii wide
        $a4 = "NtUnmapViewOfSection"  ascii wide
        $a5 = "QueueUserAPC"          ascii wide
        $a6 = "SetThreadContext"      ascii wide
    condition:
        2 of ($a*)
}
