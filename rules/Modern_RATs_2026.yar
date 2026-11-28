rule Windows_RAT_AsyncRAT_Quasar_Pulsar_SaltInvariant {
    meta:
        threat_name = "Windows.RAT.Async_Venom_Quasar_Pulsar"
        date = "2026-11-28"
        severity = 100
    strings:

        $salt = { BF EB 1E 56 FB CD 97 3B B2 19 02 24 30 A5 78 43 00 3D 56 44 D2 1E 62 B9 D4 F1 80 E7 E6 C3 39 41 }
        $kdf  = "Rfc2898DeriveBytes" ascii wide
        $ssl  = "SslStream" ascii wide
    condition:
        $salt and ($kdf or $ssl)
}

rule Windows_RAT_AsyncRAT_Venom_MsgPack_Protocol {
    meta:
        threat_name = "Windows.RAT.AsyncRAT_VenomRAT"
        date = "2026-11-28"
        severity = 100
    strings:

        $m1 = "Pac_ket" ascii wide fullword
        $m2 = "sendPlugin" ascii wide fullword
        $m3 = "savePlugin" ascii wide fullword
        $m4 = "get_ActivatePong" ascii wide fullword
        $m5 = "HVNC_REPLY_MESSAGE" ascii wide fullword
        $m6 = "\\nuR\\noisreVtnerruC\\swodniW\\tfosorciM\\erawtfoS" wide fullword
    condition:
        3 of them or ($m1 and ($m2 or $m3))
}

rule Windows_RAT_Pulsar_Quasar_WireProtocol {
    meta:
        threat_name = "Windows.RAT.Pulsar_Quasar"
        date = "2026-11-28"
        severity = 100
    strings:
        $p1 = "Pulsar.Common" ascii wide
        $p2 = "Pulsar.Client" ascii wide
        $q1 = "Quasar.Common" ascii wide
        $q2 = "Quasar.Client" ascii wide
        $w1 = "GetKeyloggerLogsResponse" ascii wide fullword
        $w2 = "DoProcessStart" ascii wide fullword
        $w3 = "DoShellExecute" ascii wide fullword
        $w4 = "DoAskElevate" ascii wide fullword
        $w5 = "ClientIdentification" ascii wide fullword
    condition:
        any of ($p1, $p2, $q1, $q2) or 3 of ($w*)
}

rule Windows_RAT_XenoRAT_v2 {
    meta:
        threat_name = "Windows.RAT.XenoRAT"
        date = "2026-11-28"
        severity = 100
    strings:
        $x1 = "XenoClient" ascii wide
        $x2 = "XenoUpdateManager" ascii wide
        $x3 = "Compression.Lz4" ascii wide
        $x4 = "SocketHandler" ascii wide
        $x5 = "RtlSetProcessIsCritical" ascii wide
        $x6 = "HiddenVNC" ascii wide nocase
    condition:
        ($x1 or $x2) or (3 of ($x3, $x4, $x5, $x6) and ($x1 or $x2))
}

rule Windows_RAT_HVNC_HiddenDesktop_Engine {
    meta:
        threat_name = "Windows.RAT.HVNC_Implant"
        date = "2026-11-28"
        severity = 95
    strings:
        $d1 = "CreateDesktop" ascii wide
        $d2 = "SetThreadDesktop" ascii wide
        $b1 = "--no-sandbox --allow-no-sandbox-job --disable-3d-apis" ascii wide
        $b2 = "--disable-gpu --disable-d3d11" ascii wide
        $c1 = "chrome.exe" ascii wide nocase
        $c2 = "msedge.exe" ascii wide nocase
        $p1 = "PrintWindow" ascii
    condition:
        ($d1 and $d2) and ($b1 or ($b2 and $p1 and ($c1 or $c2)))
}

rule Windows_RAT_ValleyRAT_SilverFox_Gh0st {
    meta:
        threat_name = "Windows.RAT.ValleyRAT_SilverFox"
        date = "2026-11-28"
        severity = 100
    strings:
        $v1 = "ScreenSpy" ascii wide
        $v2 = "ShellManager" ascii wide
        $v3 = "KeyboardManager" ascii wide
        $v4 = "RegeditManager" ascii wide
        $v5 = "SystemManager" ascii wide
        $v6 = "AudioManager" ascii wide
    condition:
        4 of them
}

rule Windows_RAT_Sliver_C2_Go_Implant {
    meta:
        threat_name = "Windows.RAT.SliverC2_Implant"
        date = "2026-11-28"
        severity = 100
    strings:
        $s1 = "github.com/bishopfox/sliver/implant" ascii
        $s2 = "sliverpb.Envelope" ascii
        $s3 = "sliverpb.Register" ascii
        $s4 = "StartPivotListener" ascii
        $s5 = "ExecuteAssemblyReq" ascii
    condition:
        2 of them
}

rule Windows_RAT_Abused_NetSupport_Client {
    meta:
        threat_name = "Windows.RAT.NetSupport_Backdoor"
        date = "2026-11-28"
        severity = 90
    strings:
        $n1 = "client32.ini" ascii wide nocase
        $n2 = "NSM_LIC" ascii wide
        $n3 = "GatewayAddress=" ascii wide
        $n4 = "htctl32.dll" ascii wide nocase
        $n5 = "pcicapi.dll" ascii wide nocase
    condition:
        4 of them
}

rule Windows_RAT_Loader_Donut_CLR {
    meta:
        threat_name = "Windows.RAT.Donut_CLR_Stager"
        date = "2026-11-28"
        severity = 100
    strings:
        $clr1 = "v4.0.30319" ascii wide
        $clr2 = "CorBindToRuntime" ascii
        $clr3 = "mscoree.dll" ascii nocase
        $wldp = "WldpQueryDynamicCodeTrust" ascii
    condition:
        all of them
}

rule Windows_RAT_Telegram_Bot_C2 {
    meta:
        threat_name = "Windows.RAT.TelegramBotC2"
        date = "2026-11-28"
        severity = 95
    strings:
        $tg_api   = "https://api.telegram.org/bot" ascii wide nocase
        $tg_upd   = "/getUpdates" ascii wide nocase
        $rat_cmd1 = "/screenshot" ascii wide nocase
        $rat_cmd2 = "/webcam" ascii wide nocase
        $rat_cmd3 = "/keylogger" ascii wide nocase
        $rat_cmd4 = "/shell" ascii wide nocase
        $rat_cmd5 = "/bsod" ascii wide nocase
        $rat_cmd6 = "/hvnc" ascii wide nocase
        $rat_cmd7 = "/mic" ascii wide nocase
    condition:
        $tg_api and $tg_upd and (2 of ($rat_cmd*))
}

rule Windows_RAT_Discord_Bot_C2 {
    meta:
        threat_name = "Windows.RAT.DiscordBotC2"
        date = "2026-11-28"
        severity = 95
    strings:
        $dc_gw   = "wss://gateway.discord.gg" ascii wide nocase
        $dc_api  = "discord.com/api/v" ascii wide nocase
        $cmd1    = "!shell" ascii wide nocase
        $cmd2    = "!screenshot" ascii wide nocase
        $cmd3    = "!webcam" ascii wide nocase
        $cmd4    = "!keylog" ascii wide nocase
        $cmd5    = "!bsod" ascii wide nocase
        $cmd6    = "!uacbypass" ascii wide nocase
    condition:
        ($dc_gw or $dc_api) and (3 of ($cmd*))
}
