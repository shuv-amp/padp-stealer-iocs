# Detection notes

Derived from static analysis of the samples in `hashes.csv` and a controlled replay of the exfiltration request (`analysis.md`, section 6).

## Network

### macOS panel (`404padp.apple02cdn.com`)
| What | Pattern |
|---|---|
| Stage-2 download (Rust loader) | `/usr/bin/curl -fL --http1.1 --connect-timeout 10 --max-time 300 -C - -o /tmp/.sn… https://404padp.apple02cdn.com/2303037cfa7a07c3/{p-*.bin, a-*.bin}`. `browser_agent.tar.gz` is served from the same path. |
| Loader uploads (`sn_http`, NSURLSession) | `PUT /v1/asset/<id>` with `X-Upload-Token`, `X-File-Size`, `X-File-Sha256` and User-Agent `com.apple.SoftwareUpdate/1.0` |
| Agent beacon (fake Finder) | `POST /v1/agent/{ping, clip, log, fda-status, regrab-status, ext-deploy-status}`, `Content-Type: application/json`, User-Agent `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36` (cut off, with no browser token after it) |
| Exfil to panel (fake Finder) | `POST /v1/asset/<id>/init`, then `PUT /v1/asset/<id>` with headers `X-Upload-Token`, `X-File-Size` and `Content-Type: application/octet-stream`. The upload ID has the form `<unix time>-<pid>-<random>`. |

### Exfil through public file hosts
When the panel upload fails, the persistent agent (fake `Finder`) falls back to:

1. `POST https://tmp0.cc/api/v1/upload` (multipart). Field order: `expires=1d`, `maxDownloads=1`, then `file` with filename `archive.zip`. The agent keeps only `directDownloadUrl` from the response.
2. `POST https://temp.sh/upload` (multipart, `file` = `archive.zip`). The response is a plain-text URL.

Both requests come from libcurl but claim to be Safari 17:

```
User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15
Accept: */*
Content-Type: multipart/form-data; boundary=------------------------<22 chars>
Transfer-Encoding: chunked        (HTTP/1.1 only; the file is streamed with unknown size)
Expect: 100-continue              (HTTP/1.1 only)
```

A Safari User-Agent with a curl-style boundary, no `Accept-Language`, no `Origin`/`Referer`, and a chunked upload of `archive.zip` makes a strong combined signal.

The operator can also push code: the `script_url` command makes the same libcurl GET to any URL, writes the response to `/tmp/.cf-fetch-XXXXXX` and runs it with `/usr/bin/osascript`. A separate helper that routes tmp0.cc, temp.sh and filebin.net links is compiled in but has no callers in this build.

### Browser-hijack relay
`Agent.app` connects to `185.193.126.179:8790` (LiveKit/WebRTC signalling) and drives a copy of the victim's Chromium-based browser profile over the Chrome DevTools Protocol (`--remote-debugging-port`, `Page.startScreencast`, `Input.dispatchMouseEvent`).

### Windows (`sharemefile.xyz`)
- `POST /media/cdn/v1/pulse` sends an HTML "Padp INSTALL LOG" (IP, geo, PC name, CPU/GPU, AV, wallets) with an `X-API-Key` header.
- Status updates go to `/media/cdn/v1/pulse/open`, `/pulse/edit` and `/pulse/photo` (the screenshot).
- Tasking comes from `/media/cdn/v1/stream/beacon`, keys from `/media/cdn/v1/cipher/key`.

## Host (macOS)

- A process named `Finder` running from anywhere other than `/System/Library/CoreServices/Finder.app`.
- `~/Library/Application Support/System/Finder.app` with bundle ID `com.apple.finder.helper`, ad-hoc signed.
- A LaunchAgent labelled `com.apple.finder.sessionagent.*`. A LaunchDaemon `com.apple.SystemServices` with helper `/Library/PrivilegedHelperTools/com.apple.SystemServices/SystemServices`.
- `pgrep -x BTMNotificationAgent | xargs kill -SIGKILL` (or `SIGSTOP`) run from a user process. This suppresses the "Background item added" notification.
- `security set-generic-password-partition-list` and `security unlock-keychain` run by a non-Apple process.
- `xattr -cr` on freshly written app bundles (quarantine removal).
- Repeated Full Disk Access prompts that name "Finder".
- Files: `/tmp/.sn-loader.lock`, `/tmp/.fda-harvest*`, `/tmp/fda_probe.txt`, `/tmp/fda_run_status.log`, `/tmp/.snr-*`, `/tmp/.cf-fetch-*`, `/tmp/.sonoma_probe_*`, `/var/tmp/.<16 hex>.zip`, `~/.chrome-cdp-profile*`.

## Host (Windows)

- `PadpSetup.exe` is a renamed, genuine Microsoft-signed `easinvoker.exe` that loads a non-Microsoft `samcli.dll` from its own folder. The real DLL sits next to it as `samcli2.dll`.
- `data\edge.dat` is about 64 MB of RC4 ciphertext (binary padding).
- Folders `%APPDATA%\CurrentDirector`, `%LOCALAPPDATA%\CurrentDirector`, `C:\Users\Public\CurrentDirector`. A `runtime.exe` under `%LOCALAPPDATA%`.
- Defender exclusions added with `Add-MpPreference -ExclusionPath`. Check with `Get-MpPreference | Select -Expand ExclusionPath`.
- An Electron binary started with `ELECTRON_RUN_AS_NODE=1`.

## Am I infected? (macOS, read-only)

```sh
ls ~/Library/LaunchAgents | grep -i 'com.apple.finder.sessionagent'
ls -d "$HOME/Library/Application Support/System/Finder.app" \
      /Library/PrivilegedHelperTools/com.apple.SystemServices 2>/dev/null
ls -d /tmp/.sn-loader.lock /tmp/.fda-harvest* ~/.chrome-cdp-profile* 2>/dev/null
ps -axo pid,comm | grep -E '/Finder$' | grep -v '/System/Library/CoreServices/Finder.app'
```

If anything shows up, disconnect the Mac from the network. Then, **from a different, clean device**:
1. Change your Apple ID, email, GitHub, cloud and exchange passwords.
2. Revoke all sessions and tokens (GitHub PATs, cloud CLI tokens, AI API keys, Slack, npm, PyPI).
3. Move funds out of any wallet whose seed or keys were ever on that Mac, in a screenshot or in Notes.
4. Erase the Mac and reinstall macOS.

## YARA

`yara/padp.yar` has 8 rules. All 8 fire on the samples: 11 of 11 malicious files, plus the phishing pages.

False-positive testing found no matches on:
- the genuine `samcli2.dll`, `easinvoker.exe`, LiveKit frameworks and `vcruntime`
- 38 genuine macOS files, including the real Finder, Dock, SystemUIServer, `security`, `curl`, `osascript`, `screencapture`, `libcurl`, the VS Code and Brave executables, and VS Code's Electron JavaScript
- every file under `/usr/bin` and `/usr/lib` on a Debian 13 system

```sh
yara -r yara/padp.yar /path/to/scan
```
