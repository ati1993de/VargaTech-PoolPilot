# VargaTech PoolPilot v0.1.0

**Free, MIT-licensed local mining dashboard / Kostenloses lokales Mining-Dashboard**

PoolPilot is a self-contained desktop companion. It opens a polished local browser interface, not a hosted web application. No account, external scripts, telemetry, wallet seed, mining password or private key. The first release is intentionally **read-only**: it cannot set pools, overclock, reboot or flash devices. Use the device's own website to review and change settings yourself. Never expose a miner or PoolPilot to the internet.

## Windows x64

- **Portable:** extract the ZIP, double-click `PoolPilot.exe`; a local browser tab opens. If no browser appears, copy the local URL from the terminal window. Use **Exit / Beenden** to stop the local service, or close the terminal. No administrator access needed.
- **Installer:** run `VargaTech-PoolPilot-0.1.0-Windows-x64-Setup.exe`, confirm the per-user installation. Installs only to `%LOCALAPPDATA%\Programs\VargaTech PoolPilot` and creates a Start menu launcher. The installer is **unsigned**; Windows may display SmartScreen. Verify SHA-256 against the published `SHA256SUMS` and only run the official release. Installer is custom, not an MSI/NSIS installer; use `Uninstall.cmd` in the install directory to remove app files and launch shortcut. No registry or startup change. Close PoolPilot before uninstalling/upgrading.
- Linux amd64: extract the ZIP, run `chmod +x PoolPilot-linux-x64` and `./PoolPilot-linux-x64`; opens the default browser. `--no-browser` prints the local URL. `--version` prints version. A standard browser is required.

## What works

- Manual read-only HTTP GET `/api/system/info` on **port 80** for a directly connected RFC1918 IPv4 device; user-confirmed bounded `/24–/30` discovery (at most 254 addresses, 12 concurrent requests, 45-second bound). No automatic discovery and no routed/private remote network scan. Optional per-device refresh every 15 seconds only after adding miners.
- AxeOS-compatible Bitaxe and compatible LuckyMiner telemetry: current GH/s, temperature sensors, VR temperature, power watts, accepted/rejected shares, best share difficulty, pool difficulty, firmware/model/board, pool host/port. Missing or invalid values display `—`. Firmware schemas vary; older LuckyMiner support is conditional on a compatible read-only API. No claim to support every firmware. Never sends remote configuration changes. Device data remains only in local app memory until closed.
- Operator-owned MiningHashPool BTC/BCH and VMESH beta presets (4661/4662/4663), MergedSOLO (3950), BCH+VMESH merged (3952), BTCHashPool (3350), a separate private-pool notice without publishing an endpoint or probing it. Alternatives Solo CKPool and Public Pool. MiningHashRent is operator-owned and linked only as an external site. Pool support/availability is not guaranteed.
- User-triggered TCP Stratum V1 `mining.configure` and `mining.subscribe` only. No `mining.authorize`, shares, wallet address, mining load, payout or profitability verification. Only known public presets, no arbitrary host input. DNS is checked and private destinations rejected. Latency is a lightweight protocol-response measurement, not mining performance.
- User-triggered public `https://mininghashpool.com/stats-v2/status.json`; freshness enforced, missing fields remain unavailable. Current 5-minute H/s and active TCP sessions are not individual miner counts.
- SOLO Poisson chance `1-exp(-H * seconds/(D*2^32))`, expected blocks, mean waiting time and electricity/rental costs. Approximation only, constant hashrate/difficulty assumed. No income promise, no rewards or pool fees included.

## Deutsch

PoolPilot ist ein eigenständiges, kostenloses Desktop-Programm mit einer **lokalen Browser-Oberfläche**. Kein Konto, keine externen Skripte oder Telemetrie, keine Wallet-Seeds, Schlüssel oder Mining-Passwörter. Version 0.1.0 liest nur. Pool-Einstellungen, Neustart, Firmware-Update und Übertaktung sind nicht möglich. Die Geräte-Weboberfläche kann geöffnet werden; Änderungen erfolgen dort ausschließlich durch den Nutzer.

**Windows:** ZIP entpacken und `PoolPilot.exe` starten oder den optionalen Setup-Assistenten ausführen (Installation nur für den aktuellen Nutzer, ohne Administrator/Autostart). Windows-Build ist unsigniert; SHA-256 anhand `SHA256SUMS` prüfen. **Linux:** ZIP entpacken, `chmod +x PoolPilot-linux-x64`, danach `./PoolPilot-linux-x64`. Die Browser-Oberfläche über **Beenden** schließen. Alternativ `--no-browser`, lokale URL im Terminal öffnen. Kein Netzwerkzugang zum lokalen Dashboard von anderen Rechnern.

Unterstützt: manuelle Geräte-IP im direkt verbundenen privaten LAN (Port 80), bewusst bestätigte begrenzte Netzsuche (/24–/30), lesende Telemetrie kompatibler AxeOS-/Bitaxe-/LuckyMiner-Firmware, öffentliche Pool-Presets, reine Stratum-Protokolltests, aktuelle API-Pool-Statistik und SOLO-Chance mit Strom-/Mietkosten. Fehlende Daten werden nicht erfunden. Keine garantierte Auszahlung oder Rendite; keine Änderungen an Minern oder Pools. Kompatibilität ist firmwareabhängig. Niemals Miner oder PoolPilot ins öffentliche Internet exponieren.

## Optional project support / Freiwillige Projektunterstützung

PoolPilot remains free. If you voluntarily wish to support the operator, you may copy one of these receiving addresses and use the correct network yourself. No payment is initiated by PoolPilot; no benefits, requirement or tax-deductible charity claim. These are **not default mining payout addresses**.

- **BTC (Bitcoin):** `bc1qdw2puj3g4ypqyxql7dy3jw2f29u5q7fkvd584m`
- **BCH (Bitcoin Cash):** `bitcoincash:qz0g5hkhnhgn95vp46jf6rwne9xqzlvejyk93damtn`

Freiwillige Unterstützung des Betreibers; die Software bleibt kostenlos und ohne Einschränkungen. Nur das jeweils richtige Netzwerk nutzen. Keine automatische Zahlung oder Mining-Umleitung, keine Standard-Auszahlungsadresse.

## Security & tests

Loopback only on a random port, high-entropy local access token in URL fragment (removed immediately by the UI and held in sessionStorage), exact Host and Origin checks, no CORS, restrictive CSP, no external scripts, no cookies for app authentication. Explicit allowlisted local IPv4/CIDR; no DNS names, arbitrary ports, proxies, redirects or user-provided network URL. Fixed public API/presets only. No local device write methods exist. Browser session language preference is stored locally; no miner identities or credentials stored. Close the local service when done.

`go test ./...` tests synthetic telemetry, HTTP behavior, network restrictions, bounded discovery, exact Stratum handshake, local HTTP protections and stale public data. No actual device mutation or real mining-share submission. User-provided Windows/LAN testing (if performed) is separate from these isolated tests. No independent security audit; only use in your own trusted LAN.

## Reproducible build

Official Go 1.27.5 (`https://go.dev/dl/`); no third-party dependencies. Linux shell:

```sh
export GOTOOLCHAIN=local CGO_ENABLED=0
go test ./...
GOOS=linux GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags='-s -w -buildid=' -o PoolPilot-linux-x64 .
GOOS=windows GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags='-s -w -buildid=' -o PoolPilot.exe .
cp PoolPilot.exe installer/payload.exe
cp LICENSE README.md THIRD-PARTY-NOTICES.txt GO-LICENSE.txt installer/
GOOS=windows GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags='-s -w -buildid= -H windowsgui' -o VargaTech-PoolPilot-0.1.0-Windows-x64-Setup.exe ./installer
```

Do not commit `installer/payload.exe`, build output or temporary copied notices. The setup payload is the exact portable build. Verify release checksums independently. Source code is MIT; Go runtime/standard library license in `GO-LICENSE.txt`.
