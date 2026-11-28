rule Windows_RAT_PureHVNC_Implant {
    meta:
        threat_name = "Windows.RAT.PureHVNC"
        date = "2026-11-28"
        severity = 100
    strings:
        $p1 = "PureHVNC" ascii wide fullword
        $p2 = "PureCoder" ascii wide fullword
        $p3 = "HiddenDesktop" ascii wide fullword
        $p4 = "StartHVNC" ascii wide fullword
        $p5 = "StopHVNC" ascii wide fullword
        $p6 = "CloneBrowserProfile" ascii wide
    condition:
        ($p1 and ($p2 or $p3 or $p4 or $p5)) or (3 of ($p2, $p3, $p4, $p5, $p6))
}

rule Windows_RAT_BoratRAT_Protocol {
    meta:
        threat_name = "Windows.RAT.BoratRAT"
        date = "2026-11-28"
        severity = 100
    strings:
        $b1 = "BoratRat" ascii wide nocase
        $b2 = "BoratClient" ascii wide nocase
        $m1 = "sendPlugin" ascii wide fullword
        $m2 = "ReverseProxy" ascii wide fullword
        $m3 = "RemoteDesktop" ascii wide fullword
        $m4 = "DiscordWebhook" ascii wide fullword
        $m5 = "Ransomware" ascii wide fullword
    condition:
        ($b1 or $b2) and 2 of ($m*)
}

rule Windows_RAT_Orcus_Core {
    meta:
        threat_name = "Windows.RAT.Orcus"
        date = "2026-11-28"
        severity = 100
    strings:
        $o1 = "Orcus.Administration" ascii wide
        $o2 = "Orcus.Shared.Communication" ascii wide
        $o3 = "Orcus.Plugins" ascii wide
        $o4 = "Orcus.StaticCommands" ascii wide
        $o5 = "HiddenApplication" ascii wide fullword
    condition:
        2 of ($o1, $o2, $o3, $o4) or ($o2 and $o5)
}

rule Windows_RAT_SectopRAT_ArechClient2 {
    meta:
        threat_name = "Windows.RAT.SectopRAT_ArechClient2"
        date = "2026-11-28"
        severity = 100
    strings:
        $s1 = "ArechClient" ascii wide nocase
        $s2 = "SectopRAT" ascii wide nocase
        $c1 = "/api/command" ascii wide
        $c2 = "bot_id" ascii wide fullword
        $c3 = "hvnc_start" ascii wide fullword
        $c4 = "rdp_start" ascii wide fullword
        $c5 = "GrabBrowsers" ascii wide fullword
    condition:
        ($s1 or $s2) or ($c3 and $c4 and ($c1 or $c2 or $c5))
}

rule Windows_RAT_Interlock_Backdoor {
    meta:
        threat_name = "Windows.RAT.Interlock"
        date = "2026-11-28"
        severity = 100
    strings:
        $j1 = "{\"iptarget\": \"%d.%d.%d.%d\", \"domain\": \"%s\", \"pcname\": \"%s\"" ascii wide
        $j2 = "\"cht\": \"%s\", \"chs\": \"%s\"" ascii wide
        $p1 = "/init1234" ascii wide
        $p2 = "tmp_output_interlock" ascii wide
    condition:
        $j1 or ($j2 and $p1) or ($p1 and $p2)
}

rule Windows_RAT_AdaptixC2_Beacon {
    meta:
        threat_name = "Windows.RAT.AdaptixC2"
        date = "2026-11-28"
        severity = 100
    strings:
        $a1 = "AdaptixServer" ascii wide
        $a2 = "AdaptixBeacon" ascii wide
        $a3 = "Mozilla/5.0 (Windows NT 6.2; rv:20.0) Gecko/20121202 Firefox/20.0" ascii
        $a4 = "BeaconPack" ascii fullword
        $a5 = "PivotSmbPipe" ascii fullword
    condition:
        ($a1 or $a2) or ($a3 and ($a4 or $a5)) or ($a4 and $a5)
}

rule Windows_RAT_WSHRAT_Houdini_Vjw0rm {
    meta:
        threat_name = "Windows.RAT.WSHRAT_Vjw0rm"
        date = "2026-11-28"
        severity = 95
    strings:
        $w1 = "cmd.exe /c ping 0 -n 2 & del \"" ascii wide nocase
        $w2 = "|'|'|" ascii wide
        $w3 = "<|>" ascii wide
        $c1 = "klget" ascii wide fullword
        $c2 = "sendplugin" ascii wide fullword
        $c3 = "passgrab" ascii wide fullword
        $c4 = "unsinstall" ascii wide fullword
        $v1 = "Vjw0rm" ascii wide nocase
    condition:
        ($v1 and ($w2 or $w3)) or (($w2 or $w3) and 2 of ($c1, $c2, $c3, $c4, $w1))
}

rule Windows_RAT_NanoCore_Protocol {
    meta:
        threat_name = "Windows.RAT.NanoCore"
        date = "2026-11-28"
        severity = 100
    strings:
        $n1 = "NanoCore.ClientPlugin" ascii wide
        $n2 = "NanoCore.ClientPluginHost" ascii wide
        $n3 = "IClientNetworkHost" ascii wide fullword
        $n4 = "PipeExists" ascii wide fullword
        $n5 = "PrimaryConnectionHost" ascii wide fullword
    condition:
        2 of ($n1, $n2, $n3) or ($n1 and ($n4 or $n5))
}

rule Windows_RAT_NetWire_Protocol {
    meta:
        threat_name = "Windows.RAT.NetWire"
        date = "2026-11-28"
        severity = 100
    strings:
        $nw1 = "HostId-%s" ascii
        $nw2 = "%s\\%s.bat" ascii
        $nw3 = "GET / HTTP/1.1\r\nHost: %s\r\nProxy-Connection: Keep-Alive" ascii
        $nw4 = "SOFTWARE\\NetWire" ascii wide nocase
        $nw5 = "[Scroll Lock]" ascii
        $nw6 = "call :deleteSelf&exit /b" ascii
    condition:
        $nw4 or (3 of ($nw1, $nw2, $nw3, $nw5, $nw6))
}

rule Windows_RAT_LimeRAT_Protocol {
    meta:
        threat_name = "Windows.RAT.LimeRAT"
        date = "2026-11-28"
        severity = 100
    strings:
        $l1 = "|'L'|" ascii wide
        $l2 = "LimeLogger" ascii wide fullword
        $l3 = "LimeRAT" ascii wide nocase
        $l4 = "BotKiller" ascii wide fullword
        $l5 = "Ransomware" ascii wide fullword
        $l6 = "Pastebin" ascii wide fullword
    condition:
        ($l1 and 2 of ($l2, $l3, $l4, $l5, $l6)) or ($l2 and $l3)
}

rule Windows_RAT_BitRAT_Implant {
    meta:
        threat_name = "Windows.RAT.BitRAT"
        date = "2026-11-28"
        severity = 100
    strings:
        $br1 = "BitRAT" ascii wide fullword
        $br2 = "HVNC_START" ascii wide fullword
        $br3 = "HVNC_STOP" ascii wide fullword
        $br4 = "XMRIG_START" ascii wide fullword
        $br5 = "SOCKS5_START" ascii wide fullword
    condition:
        ($br1 and any of ($br2, $br3, $br4, $br5)) or (3 of ($br2, $br3, $br4, $br5))
}

rule Windows_RAT_Covenant_Grunt {
    meta:
        threat_name = "Windows.RAT.Covenant_Grunt"
        date = "2026-11-28"
        severity = 100
    strings:
        $g1 = "GruntSMB" ascii wide fullword
        $g2 = "GruntHTTP" ascii wide fullword
        $g3 = "GruntBridge" ascii wide fullword
        $g4 = "Stage0Body" ascii wide fullword
        $g5 = "ExecuteStager" ascii wide fullword
    condition:
        2 of ($g1, $g2, $g3) or (($g1 or $g2) and ($g4 or $g5))
}

rule Windows_RAT_PlayfulGhost_Backdoor {
    meta:
        threat_name = "Windows.RAT.PlayfulGhost"
        date = "2026-11-28"
        severity = 100
    strings:
        $pg1 = "ScreenManager" ascii wide fullword
        $pg2 = "KeyboardManager" ascii wide fullword
        $pg3 = "ShellManager" ascii wide fullword
        $pg4 = "AudioManager" ascii wide fullword
        $pg5 = "QQLaunch.lnk" ascii wide nocase
        $pg6 = "LetsVPN" ascii wide
    condition:
        (3 of ($pg1, $pg2, $pg3, $pg4)) and ($pg5 or $pg6)
}

rule Windows_RAT_MostereRAT_Implant {
    meta:
        threat_name = "Windows.RAT.MostereRAT"
        date = "2026-11-28"
        severity = 100
    strings:
        $m1 = "MostereRAT" ascii wide nocase
        $m2 = "krnln.fnr" ascii wide nocase
        $m3 = "eAPI.fne" ascii wide nocase
        $m4 = "dp1.fne" ascii wide nocase
        $m5 = "RtlSetProcessIsCritical" ascii
        $m6 = "CreateDesktopA" ascii
    condition:
        $m1 or (2 of ($m2, $m3, $m4) and $m5 and $m6)
}
