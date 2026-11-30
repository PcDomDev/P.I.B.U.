# P.I.B.U.

Encrypted file transfer between your own devices. No account, no cloud storage, no size limit.
Made by PcDomDev. [Русская версия](README.ru.md)

**Platforms:** Windows · Linux · macOS · Android

## What it does

- **Send** files or folders → get a short code like `K7M2-9QX4` → the receiver enters it, confirms, files arrive.
- **End-to-end encrypted** with a key derived from the code (PAKE + AES-256-GCM). Nothing is stored anywhere.
- **Up to 10 recipients at once**, each with its own progress, pause and cancel. Pause/cancel is synced to both sides.
- **Finds friends automatically** on the same network (broadcast + subnet scan). Across the internet it connects directly (STUN + UDP hole punching + QUIC); public servers only exchange encrypted addresses, never files.
- **Large files**: streamed, pipelined, no size limit; progress is based on what the receiver confirmed.
- **Android extras**: create a local Wi-Fi network with a QR code, background transfers, choose the download folder.
- **Tools**: connection speed test, disk speed test, ping, completion notifications, themes (dark / light / glass), RU/EN.

## Get it

Pre-built files: **Releases** (tags `v*`) or the **Actions** tab → latest run → artifacts `pibu-desktop`, `pibu-android`.

| Platform | File | Start |
|---|---|---|
| Windows | `pibu-windows.zip` | run `pibu.exe` (keep the `pibu-data` folder next to it) |
| Linux | `pibu-linux.zip` | `./pibu`, optional `./install-icon.sh` for the menu entry |
| macOS | `pibu-macos-arm64.zip` / `pibu-macos-intel.zip` | open `PIBU.app` (see `README.txt` inside) |
| Android 10+ | `pibu-android.apk` | install the APK |

## Build from source

| Target | Windows | Linux / macOS | Needs |
|---|---|---|---|
| Desktop | [`scripts/build-desktop.bat`](scripts/build-desktop.bat) | [`scripts/build-desktop.sh`](scripts/build-desktop.sh) | Go 1.24+ |
| Android | [`scripts/build-android.bat`](scripts/build-android.bat) | [`scripts/build-android.sh`](scripts/build-android.sh) | Go, JDK 17, Android SDK + NDK |
| Run for development | [`scripts/dev.bat`](scripts/dev.bat) | [`scripts/dev.sh`](scripts/dev.sh) | Go 1.24+ |

Details and troubleshooting: [docs/BUILDING.md](docs/BUILDING.md). GitHub builds everything automatically: [`.github/workflows/build.yml`](.github/workflows/build.yml).

## Repository layout

| Path | Contents |
|---|---|
| [`core/`](core/) | Transfer engine: crypto channel, sessions, pause/cancel, discovery, internet mode, storage abstraction |
| [`bridge/`](bridge/) | gomobile entry point used by the Android app |
| [`internal/httpui/`](internal/httpui/) | Local HTTP API that connects the interface to the engine |
| [`cmd/pibu/`](cmd/pibu/) | Programs: Windows (WebView2 window, tray) and Linux/macOS (browser app window) |
| [`ui/`](ui/) | Shared interface: one HTML file, bundled font and icon |
| [`android/`](android/) | Android app (Kotlin shell, Gradle project with wrapper) |
| [`packaging/`](packaging/) | macOS `Info.plist`, Linux menu-entry installer |
| [`assets/`](assets/) | App icons (PNG, ICO, ICNS) |
| [`scripts/`](scripts/) | Build and dev scripts |
| [`third_party/go-webview2/`](third_party/go-webview2/) | Patched copy of go-webview2 (MIT): reads dropped file paths |
| [`docs/`](docs/) | [Architecture and protocol](docs/ARCHITECTURE.md), [building](docs/BUILDING.md) |

## Tests

```
go test ./core ./bridge
```

Covers transfers, multi-recipient, pause/cancel sync, keep/delete partial files, speed test, internet mode (loopback QUIC with a fake mailbox) and the Android storage wrapper.

## Notes

- Licence: [MIT](LICENSE). Third-party components: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
- Not yet tested on real NATs: internet mode needs a cone-type NAT on at least one side (it will not work through carrier-grade or symmetric NAT on both).
- Unsigned builds: Windows SmartScreen and macOS Gatekeeper will warn on first start.
