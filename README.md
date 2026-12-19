<p align="center">
  <img src="app/icons/AppIcon.png" width="96" height="96" alt="Relay app icon" />
</p>

<h1 align="center">Relay</h1>

<p align="center">
  <strong>Native Android Cross-Device Services for macOS</strong><br/>
  App mirroring, notifications, Finder file access, DND/clipboard sync, and Instant Hotspot — no Android companion app and no root required.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/macOS-12%2B%20(Apple%20Silicon%20%26%20Intel)-000000?logo=apple&logoColor=white" alt="macOS 12+" />
  <img src="https://img.shields.io/badge/Android-17%2B%20(Stock%20GMS)-3DDC84?logo=android&logoColor=white" alt="Android 17+" />
  <img src="https://img.shields.io/badge/License-MIT-blue" alt="MIT License" />
</p>

---

Relay speaks Google's stock Cross-Device Services protocols (`Nearby Presence`, `Nearby Connections`, `DeviceLink`, `AmbientStreaming` / `AppCast`, `CompanionTransportService`, and `SharedConnectivity`) directly from a lightweight Rust daemon and native AppKit menu bar app.

<p align="center">
  <table>
    <tr>
      <td align="center"><img src="docs/screenshots/apps-grid.png" width="210" alt="Relay app grid over Wi-Fi LAN" /><br/><sub><b>App Launcher (Wi-Fi LAN)</b></sub></td>
      <td align="center"><img src="docs/screenshots/app-mirroring.png" width="205" alt="AppCast mirroring window" /><br/><sub><b>App Mirroring (AppCast)</b></sub></td>
      <td align="center"><img src="docs/screenshots/ble-compact.png" width="210" alt="Compact Bluetooth LE popover" /><br/><sub><b>Bluetooth LE &amp; Hotspot</b></sub></td>
      <td align="center"><img src="docs/screenshots/settings.png" width="210" alt="Relay settings popover" /><br/><sub><b>Settings &amp; Keybox</b></sub></td>
    </tr>
  </table>
</p>

<p align="center">
  <img src="docs/screenshots/finder-files.png" width="680" alt="Native macOS Finder FileProvider integration" /><br/>
  <sub><b>Native Finder Integration (Read/Write FileProvider)</b></sub>
</p>

## Features & Compatibility

> **Android version requirement:** Most `DeviceLink` features (App Mirroring, Finder Files, Notification Sync, DND & Clipboard Sync) rely on Google's **Android 17+** `AmbientStreaming` / Cross-Device Services stack. BLE `SharedConnectivity` features (Instant Hotspot, Instant Wi-Fi, Battery) work on older Android versions with stock Google Play Services.

| Feature | Same Wi-Fi LAN¹ | Bluetooth LE only | Android | Status / Notes |
|---|:---:|:---:|:---:|---|
| **App Mirroring (AppCast)** | ✅ | ❌ | 17+ | H.264/HEVC video, Opus audio, touch/scroll/keyboard, resize, click-notification to open. Requires attestation keybox. |
| **Notification Sync** | ✅ | ❌ | 17+ | Native macOS banners with Android app/sender icons, inline **Reply**, **Dismiss**, and click-to-stream in AppCast. |
| **Finder File Access** | ✅ | ❌ | 17+ | Read/write native macOS `FileProvider` in Finder's **Locations** sidebar (`/sdcard`). |
| **Do Not Disturb Sync** | ✅ | ❌ | 17+ | Bidirectional macOS Focus ↔ Android DND. Requires attestation keybox + macOS Shortcuts. |
| **Universal Clipboard** | ✅ | ❌ | 17+ | Bidirectional text sync (plus in-stream AppCast clipboard). Requires attestation keybox. |
| **Instant Hotspot** | — | ✅ | 11+ | One-click start & remote stop over BLE anywhere. |
| **Instant Wi-Fi Share** | — | ✅ | 11+ | One-click join when phone is on a shareable WPA2/WPA3 network. |
| **Live Battery %** | ✅² | ✅ | 11+ | Shown in menu bar while phone advertises BLE `SharedConnectivity` (cellular or personal WPA2/WPA3 Wi-Fi). |
| **Task Handoff ("Continue on…")** | 🚧 | ❌ | 17+ | *Not implemented yet* (protocol advertised by phone; web/app handoff planned). |
| **Quick Share (Nearby Share)** | 🚧 | 🚧 | 10+ | *Not implemented* — use Finder File Access for drag-and-drop with your own phone. |
| **Cellular Phone Call Sync** | ❌ | ❌ | — | *Not supported by Google's `AmbientStreaming` protocol* (incoming call notifications still sync). |

<sub>¹ *Why Wi-Fi LAN only for `DeviceLink`?* Google's GMS enforces a `WIFI_LAN`-only policy for `com.google.ambient.streaming` (rejecting Wi-Fi Direct / Hotspot upgrades even on genuine Android Desktop / Googlebook devices). Off-LAN, use **Instant Hotspot** over BLE.</sub><br/>
<sub>² *Personal WPA2/WPA3 Wi-Fi only:* Battery % comes from BLE `SharedConnectivity` (`TetherChimeraService`), which Android keeps active alongside personal WPA2/WPA3 Wi-Fi (Relay refreshes it over idle BLE every 5 minutes, handling BLE address rotation automatically), but disables on enterprise / 802.1X Wi-Fi networks.</sub>

---

## Requirements

- **macOS 12+** (Apple Silicon or Intel) with Bluetooth LE and Wi-Fi
- **Android 17+** with stock Google Play Services & **Cross-device services** enabled *(Settings → Google → Devices & sharing → Cross-device services; BLE Hotspot / Wi-Fi Share also work on Android 11+)*
- **Attestation Keybox (`keybox.xml`)** — required by Android 17+ to unlock **App Mirroring**, **DND Sync**, and **Universal Clipboard** *(Notification Sync, Finder Files, and Instant Hotspot work without one)*
- **Build tools** *(if building from source)*: Rust (`cargo`) and Xcode Command Line Tools (`clang`, `codesign`)

---

## Quick Start

### Option 1: Prebuilt Universal `.dmg` (Apple Silicon + Intel)
Download `Relay-macos-universal.dmg` (or `.zip`) from the latest **Actions** workflow run or **Releases** page, open the DMG, and drag **Relay.app** into **Applications**.

### Option 2: Build from Source

```bash
git clone https://github.com/tui2019/Relay.git
cd Relay
./app/build_app.sh          # add --universal for arm64 + x86_64
open app/Relay.app
```

### First Launch
1. Open **Relay**, grant **Bluetooth**, **Local Network**, and **Notifications** permissions when prompted.
2. Click the Relay menu bar icon → **Sign in with Google…** — Relay automatically syncs your Nearby Presence keys and keeps them refreshed in the background.

<details>
<summary><strong>Attestation Keybox & DND Shortcuts Setup</strong></summary>

- **Attestation Keybox (`keybox.xml`)**: Required for AppCast, DND Sync, and Universal Clipboard. Either import your own file via **Relay → Settings → Attestation Keybox → Import keybox.xml…**, click **Download Latest Keybox** / **Update Keybox Now**, or enable the optional **Auto-Update Keybox** toggle. When enabled, Relay polls Google's public passive CRL every 6 hours and only downloads a fresh keybox from `evoker.qzz.io` when none is installed, the current one is revoked, or it expires within 48 hours. Every candidate is re-verified locally (SHA-256 against the catalog, Google root chain, private-key match, expiry, live CRL serials), replaced atomically with a `keybox.xml.bak` backup, and never uploaded to Google. The setting is stored in `config.json` and is **off by default**.
- **Do Not Disturb Sync**: Import the 3 included Shortcuts from [`shortcuts/`](shortcuts/) (`Relay DND On`, `Relay DND Off`, `Relay DND Status`) into macOS **Shortcuts.app** *(on non-English macOS, open `Relay DND On` and `Relay DND Off` once and re-select your localized Do Not Disturb Focus if Shortcuts displays it in English; `Relay DND Status` is language-independent)*. Relay watches macOS Focus via kernel `FSEvents` (0% idle CPU); optionally granting **Full Disk Access** to `Relay.app` lets Relay read `Assertions.json` directly in-process so `Relay DND Status` isn't even needed.

</details>

---

## Architecture

| Component | Path | Role |
|---|---|---|
| **Rust Core & Daemon** | [`core/`](core/) | Nearby Presence V0 LDT (AES-128 XEX) decryption, UKEY2 ECDH-P256 handshake, BLE Weave framing, Nearby Connections Wi-Fi LAN upgrade, `DeviceLink` RPC multiplexer (`NotificationSync`, `QuickAccess`, `AppCast`, `CompanionTransport`), OpenScreen Cast Streaming (H.264/HEVC + Opus), CDM `SecureChannel` (Submerge CRDT DND + Universal Clipboard), Instant Hotspot client, loopback FileProvider API, and Google OAuth + `NearbyPresenceService` gRPC sync. |
| **BLE / Wi-Fi Bridge** | [`bridge/`](bridge/) | Lightweight CoreBluetooth (`0xFCF1` / `0xFEF3`) and CoreWLAN helper. |
| **Native macOS App** | [`app/`](app/) | Pure AppKit menu bar UI & popover (`Relay.m`), VideoToolbox/AudioQueue AppCast player, `WKWebView` sign-in, `UNUserNotificationCenter` integration, Launch at Login, and native Finder `NSFileProviderReplicatedExtension` (`RelayFileProvider.m`). |

## Running Tests

```bash
cd core
cargo test --all-targets
```

## Security & Privacy

- Account tokens, synced Nearby Presence keys, and optional `keybox.xml` are stored locally under `~/Library/Application Support/Relay/` with `0600` owner-only permissions and are never logged.
- All local traffic is end-to-end encrypted (`D2DConnectionContext` AES-256-CBC + HMAC-SHA256, `CDM` AES-256-GCM-SIV, and AppCast AES-256-GCM control/touch + AES-128-CTR media).

## Acknowledgments

- App mirroring window layout (hover header and detached floating control pill) was visually inspired by [AirSync](https://github.com/sameerasw/airsync-mac) (implemented from scratch in Objective-C / AppKit — no source code or assets reused).

## License

[MIT](LICENSE)
