// RADO's own YARA rules, always on. `score` follows YARA Forge: 80+ severe, 65+ likely.
// The program rules need an MZ header and several signs, so that a text *about* a threat
// is not mistaken for the threat.

private rule IsProgram {
    condition:
        uint16(0) == 0x5A4D and filesize < 30MB
}

rule HackTool_Mimikatz_Binary {
    meta:
        score = 85
    strings:
        $a = "sekurlsa::" ascii wide nocase
        $b = "lsadump::" ascii wide nocase
        $c = "gentilkiwi" ascii wide
        $d = "mimikatz" ascii wide nocase
        $e = "kuhl_m_" ascii wide
    condition:
        IsProgram and 2 of them
}

rule HackTool_Rubeus {
    meta:
        score = 85
    strings:
        $a = "Rubeus" ascii wide fullword
        $b = "kerberoast" ascii wide nocase
        $c = "asreproast" ascii wide nocase
        $d = "/rc4:" ascii wide
    condition:
        IsProgram and $a and 2 of ($b, $c, $d)
}

rule HackTool_BloodHound_Collector {
    meta:
        score = 75
    strings:
        $a = "SharpHound" ascii wide
        $b = "BloodHound" ascii wide
        $c = "CollectionMethod" ascii wide
    condition:
        IsProgram and $c and 1 of ($a, $b)
}

rule HackTool_LaZagne {
    meta:
        score = 85
    strings:
        $a = "lazagne" ascii wide nocase
        $b = "softwares.browsers" ascii
        $c = "softwares.windows" ascii
    condition:
        IsProgram and $a and 1 of ($b, $c)
}

rule Trojan_CobaltStrike_Beacon {
    meta:
        score = 90
    strings:
        $a = "%s as %s\\%s: %d" ascii
        $b = "beacon.dll" ascii
        $c = "beacon.x64.dll" ascii
        $d = "ReflectiveLoader" ascii
        $e = "IEX (New-Object Net.Webclient).DownloadString('http://127.0.0.1:%u/')" ascii
        $f = "%windir%\\sysnative\\rundll32.exe" ascii nocase
    condition:
        IsProgram and 2 of them
}

rule Trojan_Metasploit_Meterpreter {
    meta:
        score = 90
    strings:
        $a = "metsrv" ascii fullword
        $b = "stdapi_sys_process" ascii
        $c = "core_channel_open" ascii
        $d = "stdapi_fs_" ascii
    condition:
        IsProgram and 2 of them
}

rule RAT_AsyncRAT {
    meta:
        score = 85
    strings:
        $a = "AsyncRAT" ascii wide
        $b = "AsyncClient" ascii wide
        $c = "Pastebin" wide
        $d = "Paste_bin" ascii wide
        $e = "Anti_Analysis" ascii
        $f = "VenomRAT" ascii wide
    condition:
        IsProgram and 2 of them
}

rule RAT_Quasar {
    meta:
        score = 80
    strings:
        $a = "Quasar.Client" ascii wide
        $b = "Quasar.Common" ascii wide
        $c = "DoDownloadAndExecute" ascii
        $d = "GetKeyloggerLogs" ascii
    condition:
        IsProgram and 2 of them
}

rule RAT_NjRAT {
    meta:
        score = 85
    strings:
        $a = "SEE_MASK_NOZONECHECKS" wide
        $b = "netsh firewall add allowedprogram" wide nocase
        $c = "cmd.exe /k ping 0 & del" wide nocase
        $d = "|'|'|" wide
    condition:
        IsProgram and 2 of them
}

rule RAT_Remcos {
    meta:
        score = 85
    strings:
        $a = "Remcos" ascii wide fullword
        $b = "Breaking-Security" ascii wide
        $c = "licence" ascii fullword
        $d = "Keylogger Started" ascii wide
        $e = "Remcos Agent initialized" ascii wide
    condition:
        IsProgram and ($e or ($b and 1 of ($a, $c, $d)) or ($a and $d))
}

rule Stealer_Generic_Browser {
    meta:
        score = 70
    strings:
        $login = "\\Login Data" ascii wide
        $state = "\\Local State" ascii wide
        $key = "encrypted_key" ascii wide
        $dpapi = "CryptUnprotectData" ascii
        $discord = "discord" ascii wide nocase
        $telegram = "api.telegram.org" ascii wide
        $hook = "/api/webhooks/" ascii wide
        $wallet = "wallet" ascii wide nocase
    condition:
        IsProgram and $login and $state and ($key or $dpapi) and 1 of ($telegram, $hook, $wallet, $discord)
}

rule Stealer_Webhook_Reporter {
    meta:
        score = 85
    strings:
        $hook1 = /discord(app)?\.com\/api\/webhooks\/[0-9]{16,20}\/[A-Za-z0-9_-]{40,}/ ascii wide
        $hook2 = /api\.telegram\.org\/bot[0-9]{8,12}:[A-Za-z0-9_-]{30,}/ ascii wide
        $a = "Login Data" ascii wide
        $b = "GetAsyncKeyState" ascii
        $c = "CryptUnprotectData" ascii
        $d = "leveldb" ascii wide
        $e = "\\Wallets\\" ascii wide nocase
    condition:
        IsProgram and 1 of ($hook*) and 1 of ($a, $b, $c, $d, $e)
}

rule Spyware_Keylogger_Mailer {
    meta:
        score = 70
    strings:
        $hook = "GetAsyncKeyState" ascii
        $name1 = "keylog" ascii wide nocase
        $send1 = "smtp." ascii wide nocase
        $send2 = "ftp://" ascii wide
        $key1 = "[BACKSPACE]" ascii wide nocase
        $key2 = "[ENTER]" ascii wide nocase
        $key3 = "[CTRL]" ascii wide nocase
    condition:
        IsProgram and $hook and 1 of ($send*) and ($name1 or 2 of ($key*))
}

rule Miner_XMRig {
    meta:
        score = 80
    strings:
        $a = "stratum+tcp://" ascii wide nocase
        $b = "donate-level" ascii wide
        $c = "XMRig" ascii wide
        $d = "randomx" ascii wide nocase
        $e = "cryptonight" ascii wide nocase
    condition:
        IsProgram and 3 of them
}

rule Ransom_Program_With_Note {
    meta:
        score = 85
    strings:
        $note1 = "files have been encrypted" ascii wide nocase
        $note2 = "files are encrypted" ascii wide nocase
        $pay1 = ".onion" ascii wide
        $pay2 = "bitcoin" ascii wide nocase
        $shadow1 = "delete shadows" ascii wide nocase
        $shadow2 = "shadowcopy delete" ascii wide nocase
    condition:
        IsProgram and 1 of ($note*) and 1 of ($pay*) and 1 of ($shadow*)
}

rule Trojan_Dropper_PowerShell {
    meta:
        score = 70
    strings:
        $a = /powershell(\.exe)? [^\x00]{0,120}-e(nc|ncodedcommand)? [A-Za-z0-9+\/]{100,}/ ascii wide nocase
        $b = "DownloadString('http" ascii wide nocase
        $c = "-WindowStyle Hidden -ExecutionPolicy Bypass" ascii wide nocase
    condition:
        IsProgram and ($a or ($b and $c))
}

rule WebShell_Known_Names {
    meta:
        score = 85
    strings:
        $php = "<?php" nocase
        $a = "c99shell" nocase
        $b = "r57shell" nocase
        $c = "b374k" nocase
        $d = "FilesMan" fullword
        $e = "WSO " fullword
    condition:
        filesize < 2MB and $php at 0 and 1 of ($a, $b, $c, $d, $e)
}

rule Trojan_Sliver_Implant {
    meta:
        score = 85
    strings:
        $a = "bishopfox/sliver" ascii
        $b = "sliverpb" ascii
        $c = "SliverRPC" ascii
    condition:
        IsProgram and 2 of them
}

rule Trojan_Havoc_Demon {
    meta:
        score = 85
    strings:
        $a = "demon.x64" ascii wide
        $b = "KaynLdr" ascii
        $c = "DemonMetaData" ascii
        $d = "Havoc" ascii wide fullword
    condition:
        IsProgram and 2 of them
}

rule HackTool_NanoDump {
    meta:
        score = 85
    strings:
        $a = "nanodump" ascii wide nocase
        $b = "lsass" ascii wide nocase
    condition:
        IsProgram and all of them
}

rule HackTool_Seatbelt {
    meta:
        score = 75
    strings:
        $a = "Seatbelt" ascii wide fullword
        $b = "SensitiveCommandLine" ascii wide
        $c = "-group=all" ascii wide
    condition:
        IsProgram and $a and 1 of ($b, $c)
}

rule Stealer_RedLine {
    meta:
        score = 85
    strings:
        $a = "ScanPasswords" ascii
        $b = "ScanCookies" ascii
        $c = "ScanTelegram" ascii
        $d = "ScanWallets" ascii
        $e = "net.tcp://" wide
    condition:
        IsProgram and 3 of them
}

rule Stealer_Lumma {
    meta:
        score = 85
    strings:
        $a = "LummaC2" ascii wide nocase
        $b = "lid=%s&j=" ascii wide
        $c = "act=receive_message" ascii wide
        $d = "act=recive_message" ascii wide
    condition:
        IsProgram and 1 of ($a, $c, $d) and ($b or $a)
}

rule Tool_Chisel_Tunnel {
    meta:
        score = 65
    strings:
        $a = "jpillora/chisel" ascii
        $b = "chisel-v" ascii
    condition:
        IsProgram and any of them
}

rule HackTool_PowerSploit_Script {
    meta:
        score = 90
    strings:
        $a = "function Invoke-ReflectivePEInjection" nocase
        $b = "function Invoke-Mimikatz" nocase
        $c = "function Invoke-Shellcode" nocase
        $d = "function Get-GPPPassword" nocase
        $e = "function Get-Keystrokes" nocase
        $f = "function Invoke-TokenManipulation" nocase
    condition:
        filesize < 8MB and any of them
}

rule HackTool_Impacket_Script {
    meta:
        score = 75
    strings:
        $a = "from impacket" ascii
        $b = "secretsdump" ascii nocase
        $c = "wmiexec" ascii nocase
        $d = "DRSUAPIMethod" ascii
        $e = "RemoteOperations" ascii
    condition:
        filesize < 2MB and $a and 2 of ($b, $c, $d, $e)
}

rule WebShell_ChinaChopper {
    meta:
        score = 90
    strings:
        $a = /<%\s*@\s*Page\s+Language\s*=\s*"?Jscript"?[^%]{0,40}%>\s*<%\s*eval\s*\(\s*Request\.Item\[/ nocase
        $b = /<\?php\s+@?eval\s*\(\s*\$_POST\[/ nocase
    condition:
        filesize < 100KB and any of them
}
