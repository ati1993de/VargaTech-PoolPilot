# VargaTech PoolPilot v0.2.0

**Free, MIT-licensed local mining dashboard / Kostenloses lokales Mining-Dashboard**

PoolPilot is a self-contained desktop companion. It opens a polished local browser cockpit, not a hosted web application. No account, external scripts, telemetry, wallet seed or private key. Discovery and telemetry are read-only by default. **v0.2.0 adds individually confirmed primary-pool configuration for the exact upstream AxeOS v2.15.4 release**; no unconfirmed batch changes, automatic redirects, reboot, overclocking or firmware writes. Unknown firmware and unsupported settings use the miner’s own web interface. Never expose a miner or PoolPilot to the internet.

## Windows x64

- **Portable:** extract the ZIP, double-click `PoolPilot.exe`; a local browser tab opens. If no browser appears, copy the local URL from the terminal window. Use **Exit / Beenden** to stop the local service, or close the terminal. No administrator access needed.
- **Installer:** run `VargaTech-PoolPilot-0.2.0-Windows-x64-Setup.exe`, confirm the per-user installation. Installs only to `%LOCALAPPDATA%\Programs\VargaTech PoolPilot` and creates a Start menu launcher. The installer is **unsigned**; Windows may display SmartScreen. Verify SHA-256 against the published `SHA256SUMS` and only run the official release. Installer is custom, not an MSI/NSIS installer; use `Uninstall.cmd` in the install directory to remove the exact app files, launch shortcut, and its own script. The folder is removed only if empty. No registry or startup change. Close PoolPilot before uninstalling/upgrading.
- Linux amd64: extract the ZIP, run `chmod +x PoolPilot-linux-x64` and `./PoolPilot-linux-x64`; opens the default browser. `--no-browser` prints the local URL. `--version` prints version. A standard browser is required.

## What works

- Manual read-only HTTP GET `/api/system/info` on **port 80** for a directly connected RFC1918 IPv4 device; user-confirmed bounded `/24–/30` discovery (at most 254 addresses, 12 concurrent requests, 45-second bound). Automatic discovery is disabled until explicit per-launch opt-in, then scans the chosen directly attached /24–/30 immediately and at most once per 5 minutes while the cockpit is open. Stop cancels the active scan and disables further scans. Revalidates attached LAN each time. Manual one-shot scan remains separately confirmed. Optional per-device refresh runs every 30 seconds in batches of at most 32 known devices (4 concurrent). No routed/private remote network scan.
- AxeOS-compatible Bitaxe and compatible LuckyMiner telemetry: current GH/s, temperature sensors, VR temperature, power watts, accepted/rejected shares, best share difficulty, pool difficulty, firmware/model/board, pool host/port. Missing or invalid values display `—`. Firmware schemas vary; older LuckyMiner support is conditional on a compatible read-only API. No claim to support every firmware. Read-only telemetry never changes device settings. Device data remains only in local app memory until closed.
- Selected-device bulk configuration: select up to 16 fresh compatible devices, preview every target and full payout username, optionally append unique IP suffix to a worker prefix. Confirm the displayed list once; requests use the same per-device one-shot consent and run sequentially, stopping before remaining devices on any failure, uncertainty or expiry. No retry or rollback. The same chosen password is entered explicitly and cleared after the action.
- Individual primary-pool change: exact upstream Bitaxe/AxeOS `v2.15.4` only, verified `PUT /api/system/pools/{id}` implementation, current primary SV1 plain TCP and complete nonsecret settings required, distinct fallback slot. Other firmware (including unverified LuckyMiner forks, SV2/TLS or missing fields) is read-only and links to the native device UI. Select a known public preset, own payout wallet address (BTC Base58/Bech32, BCH prefixed CashAddr, VMESH vm1), optional worker and new Stratum password. Preview binds the exact IP, MAC hash, firmware and config fingerprint with a two-minute one-shot challenge. Explicitly confirm before one write. Preserve the exact inactive TLS certificate string and other nonsecret settings returned by the verified firmware (without displaying or saving them). Read back host, port, user and nonsecret settings; hidden password cannot be independently verified. Device may reconnect; no reboot or automated retry/rollback; check native UI if outcome is uncertain. LAN device HTTP is unencrypted, so use only a trusted LAN. Stratum password is never persisted, old password is not collected or returned. No wallet keys/seeds. Synthetic/mock write tests only; no real miner write was performed by developers.
- Operator-owned MiningHashPool BTC/BCH and VMESH beta presets (4661/4662/4663), MergedSOLO (3950), BCH+VMESH merged (3952), BTCHashPool (3350), a separate private-pool notice without publishing an endpoint or probing it. Alternatives Solo CKPool and Public Pool. MiningHashRent is operator-owned and linked only as an external site. Pool support/availability is not guaranteed.
- User-triggered TCP Stratum V1 `mining.configure` and `mining.subscribe` only. No `mining.authorize`, shares, wallet address, mining load, payout or profitability verification. Only known public presets, no arbitrary host input. DNS is checked and private destinations rejected. Latency is a lightweight protocol-response measurement, not mining performance.
- User-triggered public `https://mininghashpool.com/stats-v2/status.json`; freshness enforced, missing fields remain unavailable. Current 5-minute H/s and active TCP sessions are not individual miner counts.
- SOLO Poisson chance `1-exp(-H * seconds/(D*2^32))`, expected blocks, mean waiting time and electricity/rental costs. Approximation only, constant hashrate/difficulty assumed. No income promise, no rewards or pool fees included.

## Deutsch

PoolPilot ist ein eigenständiges, kostenloses Desktop-Programm mit einer **lokalen Browser-Oberfläche**. Kein Konto, keine externen Skripte oder Telemetrie, keine Wallet-Seeds, Schlüssel oder gespeicherten Mining-Passwörter. Version 0.2.0 liest standardmäßig nur. Automatische lokale Suche erst nach ausdrücklicher Einwilligung für ein ausgewähltes direkt verbundenes /24–/30, danach maximal alle fünf Minuten. Einzelne Pool-Änderung ist für exakt Upstream-AxeOS v2.15.4 mit vollständigen primären SV1/TCP-Einstellungen möglich: eigene Adresse und optional Worker, neues Stratum-Passwort, konkrete Vorschau und einmalige ausdrückliche Bestätigung. Das inaktive TLS-Zertifikat und die übrigen zurückgelesenen Einstellungen bleiben exakt erhalten; nur dieser primäre Slot wird geändert; Fallback bleibt erhalten, Verbindung kann neu aufgebaut werden. Rücklesen prüft Host, Port und Benutzer, nicht das versteckte Passwort. Sammelkonfiguration: bis zu 16 aktuell erreichbare geeignete Geräte auswählen, alle Ziele und Auszahlungsbenutzernamen einzeln in der Vorschau prüfen, einmal bestätigen. Optionaler Worker-Präfix mit eindeutigem IP-Suffix. Nacheinander anwenden; beim ersten Fehler, unklarem Ergebnis oder Ablauf anhalten, restliche Geräte unverändert. Keine automatischen Schreibvorgänge, Wiederholungen, Neustarts, Firmware-Updates oder Übertaktung. Unverifizierte Firmware (einschließlich LuckyMiner-Forks) bleibt lesend und wird über die native Geräte-Weboberfläche verwaltet. Nur im vertrauenswürdigen LAN nutzen (Geräte-HTTP unverschlüsselt).

**Windows:** ZIP entpacken und `PoolPilot.exe` starten oder den optionalen Setup-Assistenten ausführen (Installation nur für den aktuellen Nutzer, ohne Administrator/Autostart). Windows-Build ist unsigniert; SHA-256 anhand `SHA256SUMS` prüfen. **Linux:** ZIP entpacken, `chmod +x PoolPilot-linux-x64`, danach `./PoolPilot-linux-x64`. Die Browser-Oberfläche über **Beenden** schließen. Alternativ `--no-browser`, lokale URL im Terminal öffnen. Kein Netzwerkzugang zum lokalen Dashboard von anderen Rechnern.

Unterstützt: manuelle Geräte-IP im direkt verbundenen privaten LAN (Port 80), bewusst bestätigte begrenzte Netzsuche (/24–/30), lesende Telemetrie kompatibler AxeOS-/Bitaxe-/LuckyMiner-Firmware, öffentliche Pool-Presets, reine Stratum-Protokolltests, aktuelle API-Pool-Statistik und SOLO-Chance mit Strom-/Mietkosten. Fehlende Daten werden nicht erfunden. Keine garantierte Auszahlung oder Rendite; Geräteänderungen nur nach ausdrücklicher Einzelbestätigung. Kompatibilität ist firmwareabhängig. Niemals Miner oder PoolPilot ins öffentliche Internet exponieren.

## Optional project support / Freiwillige Projektunterstützung

PoolPilot remains free. If you voluntarily wish to support the operator, you may copy one of these receiving addresses and use the correct network yourself. No payment is initiated by PoolPilot; no benefits, requirement or tax-deductible charity claim. These are **not default mining payout addresses**.

- **BTC (Bitcoin):** `bc1qdw2puj3g4ypqyxql7dy3jw2f29u5q7fkvd584m`
- **BCH (Bitcoin Cash):** `bitcoincash:qz0g5hkhnhgn95vp46jf6rwne9xqzlvejyk93damtn`

Freiwillige Unterstützung des Betreibers; die Software bleibt kostenlos und ohne Einschränkungen. Nur das jeweils richtige Netzwerk nutzen. Keine automatische Zahlung oder Mining-Umleitung, keine Standard-Auszahlungsadresse.

## Security & tests

Loopback only on a random port, high-entropy local access token in URL fragment (removed immediately by the UI and held in sessionStorage), exact Host and Origin checks, no CORS, restrictive CSP, no external scripts, no cookies for app authentication. Explicit allowlisted local IPv4/CIDR; no DNS names, arbitrary ports, proxies, redirects or user-provided network URL. Fixed public API/presets only. A single per-device write path is allowed only after a short-lived HMAC-bound consent preview and exact supported firmware check, revalidated MAC/config fingerprint; no automatic writes. Browser session language preference is stored locally; no miner identities or credentials stored. Close the local service when done.

`go test ./...` tests synthetic telemetry, HTTP behavior, network restrictions, bounded discovery, exact Stratum handshake, local HTTP protections and stale public data. Synthetic pool configuration write/read-back tests exercise only a mock device; no actual device mutation or real mining-share submission. User-provided Windows/LAN testing (if performed) is separate from these isolated tests. No independent security audit; only use in your own trusted LAN.

## Reproducible build

Official Go 1.27.5 (`https://go.dev/dl/`); no third-party dependencies. Linux shell:

```sh
export GOTOOLCHAIN=local CGO_ENABLED=0
go test ./...
GOOS=linux GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags='-s -w -buildid=' -o PoolPilot-linux-x64 .
GOOS=windows GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags='-s -w -buildid=' -o PoolPilot.exe .
cp PoolPilot.exe installer/payload.exe
cp LICENSE README.md THIRD-PARTY-NOTICES.txt GO-LICENSE.txt installer/
GOOS=windows GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags='-s -w -buildid= -H windowsgui' -o VargaTech-PoolPilot-0.2.0-Windows-x64-Setup.exe ./installer
```

Do not commit `installer/payload.exe`, build output or temporary copied notices. The setup payload is the exact portable build. Verify release checksums independently. Source code is MIT; Go runtime/standard library license in `GO-LICENSE.txt`.
