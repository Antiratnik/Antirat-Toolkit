rule Windows_Bootkit_BlackLotus_BlackX_Dropper {
    meta:
        description = "Detects BlackLotus / BlackX UEFI bootkit installer exploiting CVE-2022-21894 (Baton Drop)"
        severity = "CRITICAL"
    strings:
        $sb1 = "bootmgfw.efi" ascii wide nocase
        $sb2 = "bootmgfw_backup.efi" ascii wide nocase
        $sb3 = "bootmgfw.original.efi" ascii wide nocase
        $sb4 = "grubx64.efi" ascii wide nocase
        $sb5 = "\\EFI\\Microsoft\\Boot" ascii wide nocase
        $bcd1 = "nointegritychecks" ascii wide nocase
        $bcd2 = "16000048" ascii wide
        $bcd3 = "16000049" ascii wide
        $bd1 = "BatonDrop" ascii wide nocase
        $bd2 = "Windows Production PCA 2011" ascii wide nocase
        $bd3 = "HVLoader" ascii wide nocase
        $ev1 = "SetFirmwareEnvironmentVariable" ascii wide
        $ev2 = "SeSystemEnvironmentPrivilege" ascii wide
        $ev3 = "BlackLotus" ascii wide nocase
        $ev4 = "BlackX" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and
        (
            ($ev3 or $ev4 or $bd1) and (1 of ($sb*)) and (1 of ($bcd*) or $ev1 or $ev2)
            or
            ($sb5 and ($sb2 or $sb3 or $bd3) and ($ev1 or $ev2) and (1 of ($bcd*) or $bd2))
        )
}

rule Windows_Bootkit_BlackX_Ring0_ETW_AVKiller {
    meta:
        description = "Detects BlackX / BlackLotus Ring-0 kernel or EFI stage disabling ETW and AV processes"
        severity = "CRITICAL"
    strings:
        $etw1 = "EtwThreatIntProvRegHandle" ascii wide
        $etw2 = "EtwpEventWriteFull" ascii wide
        $etw3 = "EtwRegister" ascii wide
        $etw4 = "CiOptions" ascii wide
        $av1 = "avp.exe" ascii wide nocase
        $av2 = "AvastSvc.exe" ascii wide nocase
        $av3 = "klif.sys" ascii wide nocase
        $av4 = "aswSP.sys" ascii wide nocase
        $k1 = "PsSetCreateProcessNotifyRoutine" ascii
        $k2 = "ObRegisterCallbacks" ascii
        $k3 = "OslFwpKernelSetupPhase1" ascii wide
        $k4 = "BlImgLoadImageWithProgressEx" ascii wide
        $b1 = "BlackX" ascii wide nocase
        $b2 = "BlackLotus" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and
        (
            (($k3 or $k4) and ($etw1 or $etw2 or $etw4))
            or
            (($k1 or $k2) and (1 of ($etw*)) and (2 of ($av*)))
            or
            (($b1 or $b2) and (1 of ($etw*) or $k3 or $k4))
        )
}
