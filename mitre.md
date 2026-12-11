# MITRE ATT&CK mapping

Mapped from behaviour seen in the code and the delivery chain, using ATT&CK Enterprise technique IDs. Rows marked as a capability are implemented in the code as operator commands.

| Tactic | Technique | Evidence |
|---|---|---|
| Resource Development | T1583.001 Acquire Infrastructure: Domains, T1583.006 Web Services | padp.app, driveme2026.shop, sharemefile.xyz, apple02cdn.com, onboardwiththis.shop behind Cloudflare; a Njalla VPS for the relay |
| Resource Development | T1585.002 Establish Accounts: Email Accounts | `francisvegas31993@proton.me` |
| Resource Development | T1585.001 Social Media Accounts or T1586.001 Compromise Accounts: Social Media Accounts | `@AmplixHQ` on X, an old account with years of unrelated posts, likely bought or taken over |
| Resource Development | T1587.001 Develop Capabilities: Malware | Rust loader, Swift stealer, C++ agent, Electron profiler, built on rented Macs |
| Initial Access | T1566.002 Phishing: Spearphishing Link | About four days of email from a fake client, ending in a workspace invite link to padp.app |
| Execution | T1204.002 User Execution: Malicious File | The cloned site locks the page until the victim installs the desktop app |
| Execution | T1059.002 AppleScript, T1059.004 Unix Shell | `osascript` tasks from the panel; shell commands such as `nohup`, `lsregister`, `xattr`, `pkill` |
| Execution | T1059.001 PowerShell, T1059.007 JavaScript | Hidden PowerShell for screenshots and Defender exclusions; the Electron app run as Node (`ELECTRON_RUN_AS_NODE`) |
| Persistence | T1543.001 Launch Agent, T1543.004 Launch Daemon | `com.apple.finder.sessionagent.*`; `com.apple.SystemServices` when root is available |
| Persistence | T1547.015 Boot or Logon Autostart: Login Items | `SMAppService` registration with self-repair |
| Persistence | T1176.001 Software Extensions: Browser Extensions (capability) | `deploy_ext` panel command |
| Defense Evasion | T1036.005 Masquerading: Match Legitimate Name or Location | Fake `Finder.app` with bundle ID `com.apple.finder.helper`; LaunchAgent and LaunchDaemon named `com.apple.*`; `com.apple.SoftwareUpdate/1.0` user agent; `apple02cdn.com` |
| Defense Evasion | T1574.002 Hijack Execution Flow: DLL Side-Loading | Genuine signed `easinvoker.exe` loads a malicious `samcli.dll`, which forwards to the real `samcli2.dll` |
| Defense Evasion | T1027.001 Binary Padding | `edge.dat` padded to about 64 MB |
| Defense Evasion | T1027.013 Encrypted/Encoded File, T1140 Deobfuscate/Decode Files or Information | XOR-encoded configs and strings, ChaCha20-Poly1305 stage 2, RC4 `edge.dat`, javascript-obfuscator |
| Defense Evasion | T1497.001 Virtualization/Sandbox Evasion: System Checks, T1622 Debugger Evasion | VM, sandbox and analysis-tool checks; `ptrace(PT_DENY_ATTACH)` |
| Defense Evasion | T1562.001 Impair Defenses: Disable or Modify Tools | `Add-MpPreference -ExclusionPath`; SIGSTOP/SIGKILL of `BTMNotificationAgent` to hide the background item notification |
| Defense Evasion | T1553.001 Subvert Trust Controls: Gatekeeper Bypass | `xattr -cr` strips quarantine from dropped bundles |
| Credential Access | T1056.002 Input Capture: GUI Input Capture | Fake system password window, checked against PAM |
| Credential Access | T1555.001 Keychain, T1555.003 Credentials from Web Browsers | `security unlock-keychain` and `set-generic-password-partition-list`; saved logins from 17 browsers |
| Credential Access | T1552.001 Unsecured Credentials: Credentials In Files, T1539 Steal Web Session Cookie | AI, IDE and cloud token files plus a secret regex sweep; browser cookies |
| Discovery | T1082 System Information Discovery, T1518.001 Security Software Discovery, T1217 Browser Information Discovery | `system_profiler`; installed antivirus list on Windows; wallet extension enumeration |
| Collection | T1005 Data from Local System, T1115 Clipboard Data, T1113 Screen Capture | Files, Messages, Notes and Mail; clipboard seed matching; PowerShell screenshot on Windows |
| Collection | T1185 Browser Session Hijacking | `Agent.app` drives a copy of the victim's logged-in browser over CDP and streams it via LiveKit |
| Command and Control | T1071.001 Application Layer Protocol: Web Protocols | `/v1/agent/*` on the macOS panel; `/media/cdn/v1/*` on the Windows C2 |
| Command and Control | T1105 Ingress Tool Transfer | Stage 2 and `browser_agent.tar.gz` from the panel; MSI payloads on Windows; the `script_url` command fetches a script from any URL and runs it with osascript |
| Command and Control | T1090 Proxy | Relay server at 185.193.126.179:8790 (called `prokladka` in the code) |
| Exfiltration | T1041 Exfiltration Over C2 Channel | `PUT /v1/asset/<id>` to the panel |
| Exfiltration | T1567 Exfiltration Over Web Service | Fallback uploads of `archive.zip` to tmp0.cc and temp.sh |
| Impact | T1657 Financial Theft | Wallet, seed phrase and exchange targeting; `deploy_ledger` command (capability) |

Note: the Tox peer-to-peer channel in the stealer is compiled in but disabled in this build, so it is not mapped.
