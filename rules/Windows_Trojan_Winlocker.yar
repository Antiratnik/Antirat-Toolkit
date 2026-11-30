rule Windows_Trojan_Winlocker_Behavior {
    meta:
        description = "Detects Windows Screen Locker (Winlocker) combining input lockdown, shell suppression and policy tampering"
        severity = "CRITICAL"
    strings:
        $in1 = "BlockInput" ascii wide nocase
        $in2 = "WH_KEYBOARD_LL" ascii wide
        $in3 = "SetWindowsHookEx" ascii wide
        $sh1 = "Shell_TrayWnd" ascii wide
        $sh2 = "taskmgr" ascii wide nocase
        $pol1 = "DisableTaskMgr" ascii wide
        $pol2 = "DisableRegistryTools" ascii wide
        $pol3 = "DisableCMD" ascii wide
        $pol4 = "CurrentVersion\\Winlogon" ascii wide nocase
        $crit = "RtlSetProcessIsCritical" ascii wide
        $txt1 = "Windows blocked" ascii wide nocase
        $txt2 = "Windows is locked" ascii wide nocase
        $txt3 = "Your PC is locked" ascii wide nocase
        $txt4 = "Enter password to unlock" ascii wide nocase
        $txt5 = "Заблокирован" wide
        $txt6 = "Введите пароль" wide
    condition:
        uint16(0) == 0x5A4D and
        (
            (1 of ($in*) and 1 of ($pol*) and (1 of ($sh*) or $crit or 1 of ($txt*))) or
            ($crit and 2 of ($pol*) and (1 of ($sh*) or 1 of ($txt*)))
        )
}

rule Windows_Trojan_Winlocker_UxCore_Zelya_Cat {
    meta:
        description = "Detects UxLocker / Zelya / CatLocker overlay magic and guard salt"
        severity = "CRITICAL"
    strings:
        $m1 = "UXCFG001" ascii wide
        $m2 = "UXWAV001" ascii wide
        $m3 = "UXIMG001" ascii wide
        $k1 = "ux-cfg-v1|ojb-2026|desk" ascii wide
        $k2 = "zelya.guard.v3|2026|bench" ascii wide
        $c1 = "Global\\CatCryptMutex" ascii wide
    condition:
        uint16(0) == 0x5A4D and ($m1 and ($m2 or $m3 or $k1 or $k2 or $c1))
}

rule Windows_Trojan_Winlocker_UxCryptor_Legacy {
    meta:
        description = "Detects UXCryptor / BIBORAN-Cryptor / M0reT1me-Cryptor screen locker"
        severity = "CRITICAL"
    strings:
        $u1 = "Service UXCryptor started." ascii wide
        $u2 = "M0reT1me-Cryptor" ascii wide
        $u3 = "BIBORAN-Cryptor" ascii wide
        $u4 = "$unlocker_id.ux-cryptobytes" ascii wide
        $b1 = "* Windows blocked!" ascii wide
        $b2 = "Memory section at address 0x0424" ascii wide
    condition:
        uint16(0) == 0x5A4D and (1 of ($u*)) and ($b1 or $b2 or $u4)
}

rule Windows_Trojan_MBR_Locker_Wiper {
    meta:
        description = "Detects direct PhysicalDrive0 MBR overwriter/locker tools"
        severity = "CRITICAL"
    strings:
        $drv = "\\\\.\\PhysicalDrive0" ascii wide nocase
        $wr = "WriteFile" ascii
        $priv = "RtlAdjustPrivilege" ascii
        $exit = "ExitWindowsEx" ascii
        $msg = "I am virus! Got you" ascii wide
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and
        $drv and $wr and ($priv or $exit or $msg)
}
