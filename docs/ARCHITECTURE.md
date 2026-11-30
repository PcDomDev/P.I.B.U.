# Architecture

One engine, one interface, a thin shell per platform.

```
            ui/index.html  (shared interface)
                  │  tState / tSend / tReceive ... (JS functions)
   ┌──────────────┼───────────────────────────┐
 Windows        Linux / macOS               Android
 WebView2       browser app window          WebView
 binds Go       HTTP API (internal/httpui)  HTTP API + JS interface
   └──────────────┴──────────────┬────────────┘
                              core/  (engine)
```

| Layer | Where | Role |
|---|---|---|
| Engine | [`core/`](../core/) | Everything about transfers; no UI or OS code besides storage |
| HTTP bridge | [`internal/httpui/`](../internal/httpui/) | `POST /api/<name>` with a random token and cookie, only on `127.0.0.1`; serves `ui/` |
| Windows shell | [`cmd/pibu/main_windows.go`](../cmd/pibu/main_windows.go) | WebView2 window, native dialogs, tray, drag-and-drop paths, clipboard, taskbar flash |
| Linux/macOS shell | [`cmd/pibu/main_other.go`](../cmd/pibu/main_other.go) | Starts the HTTP bridge, opens a Chromium "app" window (or the default browser), native pickers via zenity/kdialog/osascript, exits when idle |
| Android shell | [`android/`](../android/), [`bridge/`](../bridge/) | Kotlin activity + WebView, SAF/MediaStore storage, foreground service, local Wi-Fi network |

## Connecting

1. **Same network**: the receiver broadcasts `TOBU?` on UDP 47790 (plus a unicast sweep of its /24); the sender answers with its TCP port (47800–47809). Manual `ip:port` is also accepted.
2. **Internet** (if the first step finds nothing, see [`core/p2p.go`](../core/p2p.go)):
   - both sides learn their public UDP address from public STUN servers;
   - the code is stretched with PBKDF2-HMAC-SHA256 (300k iterations) into a mailbox topic and an AES-GCM key; encrypted address lists are exchanged through a public ntfy topic;
   - the sender sends small UDP packets to the guest's addresses (hole punching), the guest dials QUIC; the QUIC stream is then used like a TCP connection.

## Security

- Code: 8 characters from a 31-letter alphabet (~39.6 bits). After 5 wrong handshakes the sender stops accepting new connections.
- Handshake ([`core/core.go`](../core/core.go) `handshake`): PAKE on the code (`schollz/pake`, SIEC curve) in both directions, then HMAC key confirmation; the receiver proves first, so a wrong guess reveals nothing.
- Session keys: HKDF-SHA256 from the PAKE key, one key per direction, AES-256-GCM with counter nonces. Frames cannot be reordered, replayed or truncated unnoticed.
- QUIC's TLS uses an unauthenticated self-signed certificate on purpose: authenticity comes from the code-based handshake inside the stream.
- The mailbox and STUN servers see IP addresses and timing, never code, keys or files.
- Received paths are sanitised (no `..`, drive letters, reserved names); files are written as `name.part` and renamed when complete.

## Wire protocol

Stream of frames: `uint32 length` + AES-GCM ciphertext of `type byte || payload`.

| Type | Name | Payload |
|---|---|---|
| 1 | manifest | JSON: sender name, avatar, files `[{p, s}]`, total |
| 2 | reply | JSON: `ok`, receiver name, avatar |
| 3 | data | file bytes (≤ 1 MiB), files in manifest order |
| 4 / 5 | done / ack | – |
| 6 | control | `P` pause, `R` resume, `C` cancel, `T` speed test |
| 7 / 8 | ping / pong | 8-byte timestamp |
| 9 | error | text |
| 10 / 11 | test data / end | speed test stream |
| 12 | progress | 8-byte count received (sender shows this, not bytes it wrote) |

Flow: handshake → manifest → reply (accept/decline) → data… → done → ack. Pause is a shared flag: either side may set it, both display it. On cancel the receiver chooses to keep or delete what it already has.

## Storage abstraction

[`core/fs.go`](../core/fs.go) defines `FS` (list, open, create sink, unique names). The desktop uses plain paths; Android implements it in Kotlin ([`StorageImpl.kt`](../android/app/src/main/java/dev/pcdomdev/pibu/StorageImpl.kt)) over SAF (picked files, optional download folder) and MediaStore (`Download/PIBU`) and hands file descriptors to Go through [`bridge/`](../bridge/).

## Interface bridge

The interface calls functions named `tState`, `tSend`, `tReceive`, `tPause` … On Windows they are bound directly; elsewhere [`ui/index.html`](../ui/index.html) turns them into `fetch('/api/<name>')`. Android adds a `PibuAndroid` JavaScript object for pickers, clipboard and the Wi-Fi network. The interface polls `tState` (200 ms during a transfer, slower when idle) and renders only when the state changed.

## Known limits

- No resume after an interrupted transfer.
- No native window on Linux/macOS (Chromium app window); no tray there.
- iOS is not supported.
