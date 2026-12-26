# Installing VeriShield on Your iPhone (iOS 17+)

Apple requires every app installed on a non-jailbroken iPhone to be signed with an Apple ID before iOS will open it. VeriShield publishes two pre-compiled **arm64 iOS `.ipa`** builds (both statically linked with the real zero-dependency Rust `aarch64-apple-ios` detection engine) on **[GitHub Releases](https://github.com/robloxbot012-wq/verishield/releases/latest)**:

| Build | Best For | Extensions Included |
|---|---|---|
| **`VeriShield-iOS-Sideload-FreeAppleID.ipa`** | **Free Apple ID** (USB sideloader, Sideloadly, AltStore, SideStore) | Main iOS app + real compiled Rust arm64 engine + auto-loaded Llama 3.2 1B (1 App ID, zero paid entitlements — avoids Apple's 3-App-ID free limit) |
| **`VeriShield-iOS-Full-AllExtensions.ipa`** | **Paid Apple Developer (\$99/yr) / Xcode / TrollStore** | Main app + **all 7 native iOS extensions** (Passive Cross-App Network Shield for Chrome/Edge/Bing/Safari/Gmail/Mail/all apps, Safari Web Extension, ReplayKit Screen Shield, CallKit Call Directory, iOS 18 Live Caller ID, Live Activity, Share Extension) |

---

## Method 1 — Sideloadly or Local USB Sideloader (Fastest, Free Apple ID, Windows or Mac)

1. Download **`VeriShield-iOS-Sideload-FreeAppleID.ipa`** from the [latest GitHub Release](https://github.com/robloxbot012-wq/verishield/releases/latest).
2. Use **[Sideloadly](https://sideloadly.io/)** or your local USB sideloader (`cg50-ios-installer.exe --port 4175` → `http://127.0.0.1:4175/`).
3. Connect your iPhone with a USB cable and tap **Trust This Computer** on your iPhone.
4. Select `VeriShield-iOS-Sideload-FreeAppleID.ipa`, enter your Apple ID + 2FA, and install.
5. Once installed, on your iPhone go to **Settings → General → VPN & Device Management**, tap your Apple ID profile, and tap **Trust**.
6. *(iOS 16+ Developer Mode)*: If iOS asks, enable **Settings → Privacy & Security → Developer Mode** and reboot once.
7. Open **VeriShield** from your Home Screen!

---

## Method 2 — SideStore or AltStore (Install Directly on iPhone)

1. Open **SideStore** or **AltStore** on your iPhone.
2. Go to **Sources → `+`** and paste:
   ```
   https://raw.githubusercontent.com/robloxbot012-wq/verishield/main/apps/ios/altstore-source.json
   ```
   *(Or download `VeriShield-iOS-Sideload-FreeAppleID.ipa` in Safari and tap **Share → Open in AltStore / SideStore**.)*
3. Tap **Install** next to **VeriShield**.

---

## Method 3 — Xcode on Mac (Full 7 Native Extensions)

To enable **Passive Cross-App Network Shield**, **Safari Web Extension**, **ReplayKit Screen Shield**, **Call Directory**, **iOS 18 Live Caller ID**, **Live Activity / Dynamic Island**, and **Share Extension** on your iPhone:

```bash
git clone https://github.com/robloxbot012-wq/verishield.git
cd verishield/apps/ios
./scripts/build-xcframework.sh
brew install xcodegen
xcodegen generate --spec project-device-full.yml
open VeriShieldFull.xcodeproj
```

1. In Xcode, select your Apple Developer Team under **Signing & Capabilities** for each target (and update `com.verishield.ios` bundle ID prefix if needed).
2. Plug in your iPhone and press **Run (`⌘R`)**.
3. On your iPhone, enable extensions under:
   - **Settings → General → VPN & Device Management** (VeriShield Passive Network Shield — protects Chrome, Edge, Bing, Safari, Gmail, Apple Mail, Outlook & all apps)
   - **Settings → Apps → Safari → Extensions → VeriShield Safari Shield**
   - **Settings → Apps → Phone → Call Blocking & Identification → VeriShield**

---

## Optional: Enabling Google Sign-In in Release Builds

All offline protection works without signing in (Guest Mode). To enable live Google OAuth 2.0 + PKCE Sign-In inside pre-built GitHub Release `.ipa` files, add two GitHub Repository Secrets (`GOOGLE_CLIENT_ID` and `GOOGLE_REVERSED_CLIENT_ID`) from your Google Cloud / Firebase iOS OAuth Client, or drop a local `GoogleService-Info.plist` into `apps/ios/VeriShield/Resources/` before building in Xcode.
