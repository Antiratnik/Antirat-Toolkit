rule Windows_RAT_WebRAT_v2_Go_Implant {
    meta:
        threat_name = "Windows.RAT.WebRAT_v2"
        date = "2026-11-28"
        severity = 100
    strings:
        $sym1 = "webrat-stub/" ascii
        $sym2 = "main.startAgentWatchdog" ascii
        $sym3 = "main.runWatchdogSupervisor" ascii
        $sym4 = "main.acquireAppBoundMasterKey" ascii
        $sym5 = "main.decryptAppBoundKeyInject" ascii
        $sym6 = "main.handleRoflWS" ascii
        $sym7 = "rofl_windows.go" ascii

        $art1 = "wruntime.log" ascii wide
        $art2 = "\\\\.\\pipe\\webrat_abe_" ascii wide
        $art3 = "wrabe_active.json" ascii wide
        $art4 = "abe_payload" ascii wide
        $art5 = "/api/c2/gateway" ascii wide
        $art6 = "/api/c2/upload" ascii wide
        $art7 = "WEBR_" ascii wide
        $art8 = "--uac-off" ascii wide
        $art9 = "elevated-steal" ascii wide
    condition:
        (2 of ($sym*)) or
        (3 of ($art*)) or
        (($art2 or $art5) and ($art1 or $art7 or $art8))
}

rule Windows_RAT_WebRAT_v1_Salat_Vault {
    meta:
        threat_name = "Windows.RAT.WebRAT_Salat_TON"
        date = "2026-11-28"
        severity = 100
    strings:
        $vault = { A5 A7 A5 A5 [512] A5 A7 A5 A5 [512] A5 A7 A5 A5 }
        $s1 = "salat/task.go" ascii
        $s2 = "salat/tsc.go" ascii
        $s3 = "main.decodeFromTonAddress" ascii
        $s4 = "XG5zvsPtiPVBjRcOivTJ" ascii wide
        $s5 = "LDrx1ePUV27Zt8tq2S14" ascii wide
        $s6 = "/sa1at/" ascii wide
        $s7 = "putin@kremlin.ru" ascii
        $s8 = "Kurwa bobr" ascii
    condition:
        $vault or (2 of ($s*))
}

rule Windows_RAT_SheetRAT_GoogleSheets_C2 {
    meta:
        threat_name = "Windows.RAT.SheetRAT_GoogleSheetsC2"
        date = "2026-11-28"
        severity = 100
    strings:
        $gs1 = "sheets.googleapis.com/v4/spreadsheets/" ascii wide nocase
        $gs2 = "https://www.googleapis.com/auth/spreadsheets" ascii wide nocase
        $gs3 = "oauth2.googleapis.com/token" ascii wide nocase
        $sa1 = "iam.gserviceaccount.com" ascii wide nocase
        $sa2 = "-----BEGIN PRIVATE KEY-----" ascii wide
        $op1 = ":append" ascii wide
        $op2 = ":batchUpdate" ascii wide
        $op3 = "/values/" ascii wide
        $ex1 = "cmd.exe" ascii wide nocase
        $ex2 = "powershell" ascii wide nocase
        $ex3 = "CreateProcess" ascii
        $ex4 = "VirtualAlloc" ascii
    condition:
        ($gs1 and $op3 and ($sa1 or $sa2 or $gs3) and 1 of ($ex*)) or
        ($gs1 and $gs2 and ($op1 or $op2) and 1 of ($ex*))
}

rule Windows_RAT_Liberium_Liberix_ShadowRoot {
    meta:
        threat_name = "Windows.RAT.Liberium_Liberix"
        date = "2026-11-28"
        severity = 100
    strings:
        $id1 = "LiberiumRAT" ascii wide nocase
        $id2 = "Liberix_Server" ascii wide
        $id3 = "GGliberium" ascii wide nocase
        $id4 = "NonEuclid" ascii wide
        $id5 = "ShadowRoot" ascii wide
        $id6 = "Succues Get Folder's and File's" ascii wide
        $id7 = "UsersLogs\\Recovery\\INTELIX_" ascii wide

        $cv1 = "SOFTWARE\\Google\\CrashReports" ascii wide
        $cv2 = "cvls0" ascii wide
        $cv3 = "XorEncryptMyKey" ascii wide

        $ev1 = "nointegritychecks" ascii wide nocase
        $ev2 = "DisableBlockAtFirstSeen" ascii wide nocase
        $ev3 = "BOOTX64.EFI" ascii wide nocase
        $ev4 = "mountvol" ascii wide nocase
    condition:
        ($id1 or $id2 or $id3) or
        (2 of ($id*)) or
        ($cv1 and ($cv2 or $cv3)) or
        ($ev1 and $ev2 and $ev3 and $ev4)
}

rule Windows_RAT_Liberium_v18_Obfuscated_Implant {
    meta:
        threat_name = "Windows.RAT.Liberium"
        date = "2026-11-29"
        severity = 100
    strings:
        $clr = "BSJB" ascii
        $amsi86 = { B8 57 00 07 80 C2 18 00 }
        $amsi64 = { B8 ?? ?? 07 80 66 B8 ?? ?? B0 57 C3 }
        $etw86  = { 33 C0 C2 14 00 }
        $net1 = "X509Certificate2" ascii
        $net2 = "SslStream" ascii
        $net3 = "GetManifestResourceStream" ascii
    condition:
        $clr and $amsi64 and ($amsi86 or $etw86) and 2 of ($net*)
}

rule Windows_Rootkit_Liberium_r77_AppInit {
    meta:
        threat_name = "Windows.Rootkit.Liberium_r77"
        date = "2026-11-29"
        severity = 100
    strings:
        $sec = ".0Dev" ascii
        $hk1 = "NtQuerySystemInformation" ascii
        $hk2 = "ZwQueryDirectoryFile" ascii
        $hk3 = "NtQueryDirectoryFile" ascii
    condition:
        $sec and $hk1 and ($hk2 or $hk3)
}

rule Windows_Rootkit_GomoRAT_RecodeKit_JunkKit {
    meta:
        threat_name = "Windows.Rootkit.GomoRAT_JunkKit"
        date = "2026-11-29"
        severity = 100
    strings:
        $m1 = "Global\\GomoRat_U" ascii wide
        $m2 = "Local\\GomoRat_U" ascii wide
        $m3 = "JunkKit.dll" ascii wide
        $hk1 = "NtQuerySystemInf" ascii
        $hk2 = "NtQueryDirectory" ascii
        $hk3 = "NtEnumerateValue" ascii
    condition:
        1 of ($m*) and 1 of ($hk*)
}

rule Windows_RAT_GomoRAT_v2_LiberiumRecode {
    meta:
        threat_name = "Windows.RAT.GomoRAT_LiberiumRecode"
        date = "2026-11-29"
        severity = 100
    strings:
        $h1 = "Client.Helper.JunkKit" ascii
        $h2 = "Client.Helper.AsmiAndETW" ascii
        $h3 = "Client.Helper.SecrityHidden" ascii
        $g1 = "GomoRat_UM2" ascii wide
        $g2 = "GomoRat_ExplorerReset" ascii wide
        $g3 = "Software\\pedik" ascii wide
        $g4 = "OriginalShell" ascii wide
        $d1 = "J0in3r.BitmapDecoder" ascii
        $d2 = "J0in3r.Caesars" ascii
        $u1 = "UX-Cryptor" ascii wide
        $u2 = "MSEdgeUpdateX" ascii wide
        $u3 = "OneDrive10293" ascii wide
        $p1 = "[GHI] Processing command:" ascii wide
        $p2 = "hiddeninstall" ascii wide
        $c1 = "Error Clipboard: " ascii wide
        $c2 = "^(bc1|[13])[a-zA-HJ-NP-Z0-9]{25,39}$" ascii wide
        $c3 = "(?:^0x[a-fA-F0-9]{40}$)" ascii wide
    condition:
        2 of ($h*) or
        1 of ($g*) or
        ($d1 and $d2) or
        ($u1 and ($u2 or $u3)) or
        ($p1 and $p2) or
        ($c1 and $c2 and $c3)
}
