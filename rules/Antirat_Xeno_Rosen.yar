rule Rosen_Go_Stub_Loader {
    meta:
        description = "Detects Rosen Crypter Go-based x64 Stub / Loader with ChaCha20-Poly1305 and advanced persistence"
        author = "Antirat Cybersec Lab"
        date = "2026-09-24"
        severity = "CRITICAL"
        malware_family = "Rosen.Crypter"
        reference = "ЭЗ-2026/09-ANTIRAT-ROSEN-XENO"
    strings:
        $magic_poly = { b9 36 19 f8 }
        $pkg1 = "internal/ghosting" ascii
        $pkg2 = "internal/p3inject" ascii
        $pkg3 = "internal/taskcom" ascii
        $pkg4 = "internal/stomp" ascii
    condition:
        uint16(0) == 0x5a4d and
        ($magic_poly and 2 of ($pkg*))
}

rule Donut_AMSI_Native_Stager {
    meta:
        description = "Detects native x64 stager / Donut runner with in-memory AMSI patch"
        author = "Antirat Cybersec Lab"
        date = "2026-09-24"
        severity = "HIGH"
        malware_family = "Donut.Runner"
        reference = "ЭЗ-2026/09-ANTIRAT-ROSEN-XENO"
    strings:

        $amsi_patch = { b8 57 00 07 80 48 8b 04 24 48 83 c4 08 ff e0 }
    condition:
        uint16(0) == 0x5a4d and $amsi_patch
}

rule AsyncRAT_BedsProtector_Core {
    meta:
        description = "Detects AsyncRAT client protected with Beds-Protector / KoiVM"
        author = "Antirat Cybersec Lab"
        date = "2026-09-24"
        severity = "CRITICAL"
        malware_family = "AsyncRAT"
        reference = "ЭЗ-2026/09-ANTIRAT-ROSEN-XENO"
    strings:
        $geo_api = "http://ip-api.com/json/" wide
        $geo_ru1 = "Russian" wide
        $geo_ru2 = "ru-RU" wide
        $sb_dll1 = "cuckoomon.dll" wide
        $sb_dll2 = "cmdvrt32.dll" wide
        $sb_usr1 = "WALKER-PC" wide
        $sb_usr2 = "STRAZNJICA.GRUBUTT" wide
        $sec_oo  = ".o_o" ascii
        $sec_ro  = ".RO*" ascii
    condition:
        uint16(0) == 0x5a4d and
        ($geo_api and ($geo_ru1 or $geo_ru2)) and
        (2 of ($sb_*)) and
        ($sec_oo or $sec_ro)
}
