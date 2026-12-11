# Padp stealer campaign

IOCs, YARA rules and notes for a malware campaign that targets developers through fake freelance clients. I ran into it in December 2026 when one of these clients tried it on me.

## Short version

Someone calling himself Francis spent four days discussing a project with me. He had a real Figma file, talked through scope and haggled over price. Then he invited me to a team workspace at `padp[.]app`.

That site is a copy of Pad, a real AI workspace made by Vendrive, Inc. Once you sign in and create an organization, the page locks and tells you to install the desktop app. The desktop app is the malware.

On macOS:
1. A Rust loader pulls an encrypted second stage from `404padp.apple02cdn[.]com`.
2. The second stage is a stealer. It asks for your login password, checks it is correct, opens your Keychain without prompts, and takes browser data, crypto wallets, Messages, and credentials for AI tools, editors and cloud CLIs.
3. It then installs a fake Finder.app that stays on the machine. The fake Finder hides the macOS notification about new background items, keeps asking for Full Disk Access, and runs commands from the operator.
4. One add-on reads your screenshots with OCR to find seed phrases.
5. Another opens your own logged-in browser in the background and streams it to the operator, so 2FA does not help.

On Windows:
1. A genuine Microsoft-signed `easinvoker.exe` loads a malicious `samcli.dll`.
2. The DLL decrypts a 64 MB padded file into an Electron app named Padp Wallet Setup.
3. That app profiles your wallets and antivirus and reports to `sharemefile[.]xyz` before the operator sends anything else.

The macOS code overlaps with what Moonlock Lab reported as Sonoma and Jamf Threat Labs as PamStealer. A few AV engines call it MacSync. Comments and log strings in the code are in Russian.

## Detection when I submitted the samples (11 Dec 2026)

None of these files had been on VirusTotal before.

| File | What it is | VirusTotal |
|---|---|---|
| [Padp.dmg](https://www.virustotal.com/gui/file/1306fd59ed530bd72c9ba7d304c600ba45b0ff1aedba697b1124b24b1bb5dcc9) | macOS download | 5/61 |
| [update716a](https://www.virustotal.com/gui/file/62fcdf3515aae2cb1dd9b69b298930dd01d3563039266f9fc7aebacbdb17ba8b) | Rust loader | 6/63 |
| [v2o2kmrhso](https://www.virustotal.com/gui/file/5088728fb212d4ac78c3005b85f6e2fcdd5eba3e420238de526792b31726e57e) | MacClient stealer | 8/63 |
| [Finder](https://www.virustotal.com/gui/file/7187ef8063112e4d73abffb3efe8f4d788fd56e7c30476cb6a9b82e8a37c9289) | persistent backdoor | 0/48 |
| [Agent](https://www.virustotal.com/gui/file/663680da3fa690db128f5ff030783290b4e5a544c93b23c4c4954f9a88f6c64e) | browser hijack relay | 0/63 |
| [samcli.dll](https://www.virustotal.com/gui/file/6b91bac7d7b1af25a9e53e48e312608b96599ddf7da1b0b307459266a26b3ab3) | Windows sideload DLL | 0/67 |
| [Padp-x64-3.1.4.zip](https://www.virustotal.com/gui/file/baaca7e3b1de5a2eb8cb789b2abae6a9249343dac6e6a7178c1a22cb084a9c6c) | Windows download | 0/66 |

Apple XProtect caught 0 of the 5 macOS binaries and ClamAV caught 0 of 12. The full list with all hashes is in `hashes.csv`. The samples are also on [MalwareBazaar](https://bazaar.abuse.ch/browse/tag/padp/).

## What's here

- `analysis.md`: technical breakdown of each stage
- `detection.md`: network and host patterns, plus a quick check for infection
- `iocs.csv`: domains, IPs, URLs, user agents, OAuth clients, bundle IDs, file paths
- `hashes.csv` and `sha256.txt`: every malicious file, with VirusTotal links
- `yara/padp.yar`: 8 rules covering every stage on both platforms plus the phishing pages
- `mitre.md`: ATT&CK mapping

## Notes

- There is no malware in this repo, only hashes. Samples are on VirusTotal and MalwareBazaar.
- I left out the panel token, API keys and decryption keys recovered from the samples on purpose. Security vendors and researchers from known organisations can contact me for them.
- Everything was analysed statically in an isolated VM. The one live test was a replay of the upload code with a file of random bytes, described at the end of `analysis.md`.
- The domains, OAuth apps and abused file hosts were reported to their providers on 11 Dec 2026.

If you see this campaign or a variant, or spot a mistake, open an issue.

## License

[CC BY 4.0](LICENSE)
