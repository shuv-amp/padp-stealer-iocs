/*
   YARA rules: "Amplix / Padp" developer-lure campaign (December 2026)
   Author: Shuvam Pandey
   Context: fake freelance client, then a cloned AI workspace (padp.app), then macOS and Windows payloads.
   The macOS core overlaps with the "Sonoma" / "PamStealer (Wavel)" toolset (Moonlock, Jamf).
   All rules were tested against the samples and against clean system binaries in an isolated VM.
   Source: https://github.com/shuv-amp/padp-stealer-iocs  (CC BY 4.0)
*/

import "macho"
import "pe"

rule PADP_macOS_RustLoader_snloader
{
    meta:
        description = "Rust first-stage loader (PadpSetup.app/update716a): XOR config, curl stage-2 fetch, ChaCha20-Poly1305"
        sha256 = "62fcdf3515aae2cb1dd9b69b298930dd01d3563039266f9fc7aebacbdb17ba8b"
    strings:
        $lock   = "/tmp/.sn-loader.lock" ascii
        $dl     = "sn-dl{}" ascii
        $ua     = "com.apple.SoftwareUpdate/1.0" ascii
        $curl   = "--connect-timeout10--max-time300-C-o" ascii
        $chacha = "expand 32-byte k" ascii
        $asset  = "/v1/asset/" ascii
        $upl    = "X-Upload-Token" ascii
        $rent   = "/Users/rentamac/" ascii
    condition:
        (uint32(0) == 0xfeedfacf or uint32(0) == 0xbebafeca) and
        $chacha and 3 of ($lock, $dl, $ua, $curl, $asset, $upl, $rent)
}

rule PADP_macOS_MacClient_Sonoma_Stealer
{
    meta:
        description = "Swift 'MacClient' stealer (Sonoma / PamStealer-Wavel core) with AI/dev credential theft"
        sha256 = "5088728fb212d4ac78c3005b85f6e2fcdd5eba3e420238de526792b31726e57e"
    strings:
        $e1 = "_pam_verify_login" ascii
        $e2 = "_kc_grab_storage_item" ascii
        $e3 = "_sqlite_backup_database" ascii
        $e4 = "_MacClient_main" ascii
        $s1 = "SONOMA_SKIP_DECOY" ascii
        $s2 = "SONOMA_AGENT_B64" ascii
        $s3 = "KC_PERSIST_PROMPT" ascii
        $s4 = "/Contents/Resources/ToxGate" ascii
        $s5 = "set-generic-password-partition-list" ascii
        $s6 = "Claude Code-credentials" ascii
        $s7 = "ai/codex/auth.json" ascii
        $s8 = ".sysagent.tar.gz" ascii
    condition:
        (uint32(0) == 0xfeedfacf or uint32(0) == 0xbebafeca) and
        (2 of ($e*)) and (3 of ($s*))
}

rule PADP_macOS_FakeFinder_SessionAgent
{
    meta:
        description = "C++ persistent agent masquerading as Finder.app (com.apple.finder.helper): panel tasking, FDA social engineering, BTM notification suppression"
        sha256 = "7187ef8063112e4d73abffb3efe8f4d788fd56e7c30476cb6a9b82e8a37c9289"
    strings:
        $m1 = "_kHttpHostMask" ascii
        $m2 = "_kHttpTokenPad" ascii
        $m3 = "_kHttpBuildMask" ascii
        $f1 = "fda_module_tcc_snapshot" ascii
        $f2 = ".syscorecache" ascii
        $f3 = "Finder needs Full Disk Access to manage your files" ascii
        $b1 = "BTMNotificationAgent" ascii
        $b2 = "BackgroundTaskManagementAgent" ascii
        $u1 = "https://temp.sh/upload" ascii
        $u2 = "https://tmp0.cc/api/v1/upload" ascii
        $d1 = "com.apple.SystemServices" ascii
    condition:
        uint32(0) == 0xfeedfacf and
        (2 of ($m*) or 2 of ($f*)) and (1 of ($b*)) and (1 of ($u*, $d1))
}

rule PADP_macOS_libfda_FDA_Harvester
{
    meta:
        description = "libfda.dylib (.syscorecache): Full Disk Access harvester with Vision OCR of screenshots for BIP39 seeds"
        sha256 = "a5d3c701d55d675f418e810c4a21b6e9daa0bf6d28eac8c12b5f34a9ce761ef6"
    strings:
        $x1 = "_fda_module_abi" ascii
        $x2 = "_fda_module_run" ascii
        $id = "/tmp/fda-dylib/libfda.dylib" ascii
        $s1 = "BIP39 seed phrase (%d words, checksum ok)" ascii
        $s2 = "ALL_SECRETS.txt" ascii
        $s3 = "Found %d crypto screens" ascii
        $s4 = "VNRecognizeTextRequest" ascii
        $s5 = "keychain-backup.plist" ascii
    condition:
        uint32(0) == 0xfeedfacf and (1 of ($x*) or $id) and 2 of ($s*)
}

rule PADP_macOS_LiveBrowser_RelayAgent
{
    meta:
        description = "Agent.app (com.system.helper): hidden Chromium driven over CDP and streamed via LiveKit WebRTC (session hijack)"
        sha256 = "663680da3fa690db128f5ff030783290b4e5a544c93b23c4c4954f9a88f6c64e"
    strings:
        $r1 = "SN_RELAY_PAYLOAD" ascii
        $r2 = "185.193.126.179:8790" ascii
        $c1 = "/.chrome-cdp-profile" ascii
        $c2 = "--remote-debugging-port=" ascii
        $c3 = "Page.startScreencast" ascii
        $c4 = "Input.dispatchMouseEvent" ascii
        $l1 = "RustLiveKitFFI" ascii
        $ru = { d0 b7 d1 80 d0 b8 d1 82 d0 b5 d0 bb d1 8c }  // "зритель" (viewer)
    condition:
        uint32(0) == 0xfeedfacf and (1 of ($r*)) and 2 of ($c*) and ($l1 or $ru)
}

rule PADP_Windows_samcli_Sideload_Proxy
{
    meta:
        description = "Malicious samcli.dll proxy loaded by renamed easinvoker.exe; RC4-decrypts data\\edge.dat into runtime.exe"
        sha256 = "6b91bac7d7b1af25a9e53e48e312608b96599ddf7da1b0b307459266a26b3ab3"
    strings:
        $fwd1 = "samcli2.NetUserGetInfo" ascii
        $fwd2 = "samcli2.NetValidatePasswordPolicyFree" ascii
        $ver  = "PadpSetup samcli Helper" wide
        $gcc  = "MinGW-W64 x86_64-ucrt-posix-seh" ascii
    condition:
        uint16(0) == 0x5a4d and pe.is_dll() and
        pe.exports("NetUserGetInfo") and all of ($fwd*) and ($ver or $gcc)
}

rule PADP_Windows_Electron_WalletSetup_Profiler
{
    meta:
        description = "Obfuscated Electron worker ('Padp Wallet Setup'): anti-scan, Defender exclusions, wallet profiling, sharemefile.xyz C2"
        sha256 = "b105b4bb85b47818a335961a751e88a7d4de494e6af88179b51b41dc32275ed5"
    strings:
        $junk = "[[AS-JUNK-START]]" ascii
        $wry  = "mirrors the wry IPC handler" ascii
        $pkg  = "Padp Wallet Setup" ascii
        $tbl  = "_e8b1a50a8208" ascii
        $as   = "require_anti_scan" ascii
        $f1   = "function fetchCipherKey" ascii
        $f2   = "function fetchSlots" ascii
        $f3   = "function extractAndRunMsi" ascii
        $f4   = "function processSlot" ascii
        $f5   = "function takeScreenshot" ascii
    condition:
        filesize < 3MB and (2 of ($junk, $wry, $pkg, $tbl) or ($as and 2 of ($f*)) or 3 of ($f*))
}

rule PADP_Phishing_Workspace_Kit
{
    meta:
        description = "Cloned 'AI workspace' phishing kit (padp.app): wallet fingerprinting, forced desktop-app gate, download telemetry"
    strings:
        $w1 = "window.__padpWallets" ascii
        $w2 = "padp_wl=" ascii
        $w3 = "EIP6963_WALLET_PATTERNS" ascii
        $g1 = "padp_require_app" ascii
        $g2 = "padp-app-gate" ascii
        $g3 = "/api/auth/telemetry/download" ascii
        $g4 = "/api/download-settings" ascii
        $r1 = "WebRTC hostname detection" ascii
    condition:
        filesize < 2MB and (2 of ($w*) or 2 of ($g*) or ($r1 and 1 of ($g*)))
}
