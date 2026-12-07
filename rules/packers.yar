rule Packer_Section_Names
{
    meta:
        description = "Section names left by common executable packers"
        attack      = "T1027.002"
        severity    = "MEDIUM"
        author      = "Dhakshitha Deivanai"
    strings:
        $p1 = "UPX0"     ascii
        $p2 = "UPX1"     ascii
        $p3 = ".aspack"  ascii
        $p4 = "FSG!"     ascii
        $p5 = ".petite"  ascii
        $p6 = "MPRESS1"  ascii
    condition:
        any of them
}
