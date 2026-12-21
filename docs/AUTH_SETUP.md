# VeriShield Authentication & Social Provider Setup Guide

This guide explains how to configure **Google Account Sign-In** on Android and iOS, how VeriShield caches authenticated sessions securely for **100% offline Airplane-Mode use**, and how to enable pre-wired Phase-2 social providers (**Apple ID**, **Facebook**, and **X**).

---

## 1. Offline-First & Guest-First Authentication Principle

VeriShield **never requires an account** to protect a user:

- **Guest Mode (Default)**: Screen Shield, Link Guard, Call Shield, Voice Guard, Partner Pass QR verification, Protection Impact Summary, and all 125 languages run **100% offline with zero sign-in**.
- **Optional Sign-In (`settings_google_signin`)**: Users who choose *"Continue with Google"* gain optional cross-device settings restoration and trusted-family contact metadata backup when connected.
- **Offline Continuity**: After signing in once while online, VeriShield encrypts and caches the authenticated session locally in **Android Keystore** / **iOS Keychain**. In Airplane Mode—or even if an access token expires while offline—the user remains signed in cleanly and **protection is never interrupted or degraded**.

> **Secret Hygiene**: Live credential files (`google-services.json` and `GoogleService-Info.plist`) are explicitly listed in `.gitignore`. **Never commit live OAuth secrets or signing keystores to git.** Both Android and iOS build and pass all unit tests cleanly using tracked placeholder templates when live credentials are absent.

---

## 2. Android Setup: Google Account Sign-In via Credential Manager

VeriShield Android (`apps/android/`) uses native **AndroidX Credential Manager** (`androidx.credentials` + `com.google.android.libraries.identity.googleid`) rather than the deprecated legacy `GoogleSignInClient`.

### Step 1: Create OAuth 2.0 Credentials in Google Cloud Console

1. Open [Google Cloud Console → APIs & Services → Credentials](https://console.cloud.google.com/apis/credentials).
2. Configure the **OAuth consent screen** (External or Internal) with scopes restricted strictly to `openid`, `email`, and `profile`.
3. Create **two** OAuth 2.0 Client IDs in the same project:
   - **Web application Client ID** *(required by Android Credential Manager as `serverClientId` for ID-token audience verification)*.
   - **Android Client ID** matching:
     - Package name: `com.verishield.app`
     - SHA-1 signing certificate fingerprint (run once for debug and once for release keystore):
       ```bash
       # Debug keystore SHA-1
       keytool -list -v -keystore ~/.android/debug.keystore \
         -alias androiddebugkey -storepass android -keypass android | grep SHA1

       # Release keystore SHA-1
       keytool -list -v -keystore /path/to/verishield-release.keystore \
         -alias verishield-release | grep SHA1
       ```

### Step 2: Configure Local `google-services.json` (Untracked)

Place your downloaded `google-services.json` (or copy from the repository template if provided) at:

```text
apps/android/app/google-services.json
```

Minimal expected structure for local configuration:

```json
{
  "project_info": {
    "project_number": "000000000000",
    "project_id": "verishield-prod"
  },
  "client": [
    {
      "client_info": {
        "mobilesdk_app_id": "1:000000000000:android:0000000000000000",
        "android_client_info": {
          "package_name": "com.verishield.app"
        }
      },
      "oauth_client": [
        {
          "client_id": "YOUR_WEB_CLIENT_ID.apps.googleusercontent.com",
          "client_type": 3
        }
      ]
    }
  ]
}
```

Ensure your Web Client ID is wired into `apps/android/local.properties` or Gradle resource config (`default_web_client_id`) without committing it.

### Step 3: Runtime Flow & Android Keystore Offline Cache

1. User taps **Continue with Google** (`settings_google_signin`) in Settings.
2. `GoogleAuthProvider` builds a `GetSignInWithGoogleOption` / `GetGoogleIdOption` with a cryptographically random SHA-256 `nonce` and requests a credential via `CredentialManager.getCredential(...)`.
3. On success, `GoogleIdTokenCredential` extracts verified `sub` (stable subject ID), `displayName`, `email`, and optional `profilePictureUri`.
4. **Hardware-Backed Offline Caching**:
   - The serialized session record is encrypted with an **AES-256-GCM** key generated inside **Android Keystore** (`KeyProperties.PURPOSE_ENCRYPT | PURPOSE_DECRYPT`, `BLOCK_MODE_GCM`, `ENCRYPTION_PADDING_NONE`, hardware StrongBox/TEE when available).
   - Encrypted ciphertext + 12-byte IV are stored privately in app-only `SharedPreferences` (`MODE_PRIVATE`).
   - On subsequent app launches—including **Airplane Mode**—the cached session decrypts strictly locally with zero network requests.
5. **Sign-Out**: Calls `CredentialManager.clearCredentialState(ClearCredentialStateRequest())` and immediately wipes the encrypted session record and Keystore alias.

---

## 3. iOS Setup: Google Account Sign-In via Native OAuth 2.0 PKCE

VeriShield iOS (`apps/ios/`) implements **RFC 7636 OAuth 2.0 PKCE** directly on top of Apple's native `ASWebAuthenticationSession` and `CryptoKit` / CommonCrypto—eliminating bulky third-party Google Sign-In SDK dependencies and tracking bloat.

### Step 1: Create an iOS OAuth 2.0 Client ID

1. In [Google Cloud Console → Credentials](https://console.cloud.google.com/apis/credentials), create an **iOS** OAuth 2.0 Client ID with Bundle ID `com.verishield.app`.
2. Download the plist and save it locally (gitignored) as:
   ```text
   apps/ios/VeriShield/Resources/GoogleService-Info.plist
   ```
   Required keys:
   ```xml
   <?xml version="1.0" encoding="UTF-8"?>
   <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
   <plist version="1.0">
   <dict>
       <key>CLIENT_ID</key>
       <string>YOUR_IOS_CLIENT_ID.apps.googleusercontent.com</string>
       <key>REVERSED_CLIENT_ID</key>
       <string>com.googleusercontent.apps.YOUR_IOS_CLIENT_ID</string>
       <key>BUNDLE_ID</key>
       <string>com.verishield.app</string>
   </dict>
   </plist>
   ```
3. Register `REVERSED_CLIENT_ID` under `CFBundleURLTypes` in `apps/ios/project.yml` (or your local xcconfig overlay) so iOS routes the OAuth callback cleanly back to `ASWebAuthenticationSession`.

### Step 2: Native OAuth 2.0 PKCE (`S256`) Flow

1. Generate 32 cryptographically random bytes via `SecRandomCopyBytes` and base64url-encode them (no padding) as `code_verifier`.
2. Compute `code_challenge = BASE64URL(SHA256(ASCII(code_verifier)))` and generate a random anti-CSRF `state` token.
3. Open `ASWebAuthenticationSession` targeting:
   ```text
   https://accounts.google.com/o/oauth2/v2/auth
     ?client_id=<CLIENT_ID>
     &redirect_uri=<REVERSED_CLIENT_ID>:/oauth2redirect/google
     &response_type=code
     &scope=openid%20email%20profile
     &code_challenge=<code_challenge>
     &code_challenge_method=S256
     &state=<state>
   ```
4. Verify the returned `state`, then exchange `code` + `code_verifier` via `POST https://oauth2.googleapis.com/token` (`grant_type=authorization_code`).
5. Validate the returned ID token payload (`iss`, `aud == CLIENT_ID`, `exp`) and construct the `AuthSession` record.

### Step 3: iOS Keychain Offline Session Cache

- Session JSON is stored in Apple Keychain using `SecItemAdd` / `SecItemUpdate` with:
  - `kSecClass`: `kSecClassGenericPassword`
  - `kSecAttrService`: `"com.verishield.app.auth"`
  - `kSecAttrAccessible`: `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` (never synced unencrypted off-device, available immediately after device unlock even in Airplane Mode).
- **Sign-Out**: Removes the Keychain item via `SecItemDelete` and transitions cleanly back to Guest Mode without disabling any scam guard.

---

## 4. Modular `SocialAuthProvider` Interface & Phase-2 Providers

Both Android (Kotlin) and iOS (Swift) isolate authentication behind a uniform provider interface so additional identity providers require **zero changes** to UI state machines or offline Keystore/Keychain persistence:

```text
SocialAuthProvider
├── providerId: AuthProviderId       // GOOGLE | APPLE | FACEBOOK | X
├── isEnabled: Boolean               // Controlled centrally via AuthFeatureFlags
├── signIn(context) -> AuthSession   // Platform-native Credential Manager / PKCE flow
└── signOut() -> Unit                // Clears provider & local secure cache
```

### Provider Status Matrix

| Provider | Phase | Default UI State | Android Mechanism | iOS Mechanism |
|---|---|---|---|---|
| **Google** | **Phase 1 (Live)** | **Enabled** (`true`) | AndroidX Credential Manager (`GetGoogleIdOption`) | Native OAuth 2.0 PKCE (`ASWebAuthenticationSession`) |
| **Apple ID** | Phase 2 (Pre-wired) | Feature-flagged **OFF** (`false`) | Sign in with Apple Web OAuth 2.0 PKCE (`CustomTabsIntent`) | Native `ASAuthorizationAppleIDProvider` (`AuthenticationServices`) |
| **Facebook** | Phase 2 (Pre-wired) | Feature-flagged **OFF** (`false`) | OAuth 2.0 PKCE (`CustomTabsIntent`, `public_profile` / `email`) | OAuth 2.0 PKCE (`ASWebAuthenticationSession`) |
| **X (Twitter)** | Phase 2 (Pre-wired) | Feature-flagged **OFF** (`false`) | OAuth 2.0 PKCE (`S256`, `users.read` minimal scope) | OAuth 2.0 PKCE (`ASWebAuthenticationSession`, `S256`) |

### Enabling Phase-2 Providers (Apple ID, Facebook, X)

When ready to roll out Phase-2 social providers:

1. **Toggle Feature Flags**:
   - **Android**: Flip the target boolean in `AuthFeatureFlags` (`enableAppleSignIn`, `enableFacebookSignIn`, `enableXSignIn`) in `apps/android/`.
   - **iOS**: Flip the corresponding flag in `AuthFeatureFlags` in `apps/ios/`.
2. **Apple ID Specifics**:
   - Enable the **Sign in with Apple** capability (`com.apple.developer.applesignin`) in Apple Developer Portal and `apps/ios/project.yml` entitlements.
   - For Android Sign in with Apple, register a Services ID + verified redirect URI in Apple Developer Portal.
3. **Facebook Specifics**:
   - Register the app in Meta Developers, enable OAuth 2.0 PKCE, restrict scopes strictly to `public_profile` (avoiding the Facebook tracking SDK completely), and register the custom redirect URI (`verishield://auth/facebook`).
4. **X Specifics**:
   - Create an OAuth 2.0 Native App in the X Developer Portal, enable PKCE (`S256`), request only minimal `users.read` scope, and register `verishield://auth/x` as the callback URI.

---

## 5. Verification & Troubleshooting Checklist

- **Check `.gitignore` before pushing**: Run `git status` and confirm neither `google-services.json` nor `GoogleService-Info.plist` appears as untracked/staged.
- **Android `NoCredentialException` / `DEVELOPER_ERROR` (10)**: Almost always caused by a missing or mismatched SHA-1 fingerprint on the Android OAuth Client ID, or passing the Android Client ID instead of the **Web Client ID** as `serverClientId`.
- **iOS `ASWebAuthenticationSession` never returns**: Verify `REVERSED_CLIENT_ID` matches both `GoogleService-Info.plist` and `CFBundleURLSchemes` inside the generated `Info.plist`, and ensure `redirect_uri` uses `<REVERSED_CLIENT_ID>:/oauth2redirect/google`.
- **CI Builds Without Secrets**: CI (`android-build` and `ios-build`) intentionally builds without live OAuth plist/json secrets; auth providers gracefully report `notConfigured` if invoked without credentials while unit tests exercise Keystore/Keychain caching and provider registry logic offline.
