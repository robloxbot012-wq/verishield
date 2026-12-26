import AuthenticationServices
import Combine
import Foundation
import UIKit
import VeriShieldKit

/// Native RFC 7636 OAuth 2.0 + PKCE (`S256`) Google Account Sign-In provider built
/// exclusively on Apple `ASWebAuthenticationSession` (zero third-party CocoaPods or tracking SDKs).
@MainActor
public final class GoogleAuthProvider: NSObject, SocialAuthProvider, ASWebAuthenticationPresentationContextProviding {
    public let providerKind: AuthProviderKind = .google
    public let isEnabled: Bool
    private let configuration: GoogleOAuthConfiguration
    private var activeSession: ASWebAuthenticationSession?

    public init(
        isEnabled: Bool = AuthFeatureFlags.phase1Default.enableGoogleSignIn,
        configuration: GoogleOAuthConfiguration? = nil
    ) {
        self.isEnabled = isEnabled
        self.configuration = configuration ?? Self.loadBundledConfiguration()
        super.init()
    }

    /// Reads `CLIENT_ID` and `REVERSED_CLIENT_ID` from local untracked `GoogleService-Info.plist`
    /// or `Info.plist` (`GOOGLE_CLIENT_ID`, `GOOGLE_REVERSED_CLIENT_ID`).
    public nonisolated static func loadBundledConfiguration(bundle: Bundle = .main) -> GoogleOAuthConfiguration {
        if let plistURL = bundle.url(forResource: "GoogleService-Info", withExtension: "plist"),
           let dict = NSDictionary(contentsOf: plistURL) as? [String: Any],
           let clientID = dict["CLIENT_ID"] as? String,
           let reversed = dict["REVERSED_CLIENT_ID"] as? String {
            return GoogleOAuthConfiguration(clientID: clientID, reversedClientID: reversed)
        }
        let clientID = (bundle.object(forInfoDictionaryKey: "GOOGLE_CLIENT_ID") as? String) ?? ""
        let reversed = (bundle.object(forInfoDictionaryKey: "GOOGLE_REVERSED_CLIENT_ID") as? String) ?? ""
        return GoogleOAuthConfiguration(clientID: clientID, reversedClientID: reversed)
    }

    public func signIn() async throws -> AuthSession {
        guard isEnabled else {
            throw AuthError.providerDisabled(.google)
        }
        guard configuration.isConfigured else {
            throw AuthError.notConfigured(
                "Configure a Google OAuth Client ID in GoogleService-Info.plist or GitHub Release Secrets (GOOGLE_CLIENT_ID / GOOGLE_REVERSED_CLIENT_ID). Offline Guest Mode remains 100% active."
            )
        }

        let pkce = PKCEHelper.generateParameters()
        guard let authorizeURL = configuration.buildAuthorizationURL(pkce: pkce) else {
            throw AuthError.notConfigured("Unable to build Google authorization URL.")
        }

        let callbackURL = try await performWebAuth(url: authorizeURL, scheme: configuration.callbackScheme)
        let code = try configuration.extractAuthorizationCode(from: callbackURL, expectedState: pkce.state)
        return try await exchangeCodeForSession(code: code, codeVerifier: pkce.codeVerifier)
    }

    public func signOut() async {
        activeSession?.cancel()
        activeSession = nil
    }

    // MARK: - ASWebAuthenticationPresentationContextProviding

    public func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        if let activeWindow = scenes
            .first(where: { $0.activationState == .foregroundActive })?
            .windows
            .first(where: { $0.isKeyWindow }) {
            return activeWindow
        }
        if let anyWindow = scenes.first?.windows.first {
            return anyWindow
        }
        return ASPresentationAnchor()
    }

    // MARK: - Private OAuth 2.0 PKCE Flow

    private func performWebAuth(url: URL, scheme: String) async throws -> URL {
        try await withCheckedThrowingContinuation { continuation in
            let session = ASWebAuthenticationSession(
                url: url,
                callbackURLScheme: scheme
            ) { [weak self] callbackURL, error in
                Task { @MainActor in
                    self?.activeSession = nil
                }
                if let error {
                    let nsError = error as NSError
                    if nsError.domain == ASWebAuthenticationSessionErrorDomain,
                       nsError.code == ASWebAuthenticationSessionError.canceledLogin.rawValue {
                        continuation.resume(throwing: AuthError.userCancelled)
                    } else {
                        continuation.resume(throwing: AuthError.networkUnavailable)
                    }
                    return
                }
                guard let callbackURL else {
                    continuation.resume(throwing: AuthError.invalidCallback)
                    return
                }
                continuation.resume(returning: callbackURL)
            }
            session.presentationContextProvider = self
            session.prefersEphemeralWebBrowserSession = false
            self.activeSession = session
            if !session.start() {
                self.activeSession = nil
                continuation.resume(throwing: AuthError.notConfigured("Failed to start ASWebAuthenticationSession."))
            }
        }
    }

    private func exchangeCodeForSession(code: String, codeVerifier: String) async throws -> AuthSession {
        guard let tokenURL = URL(string: GoogleOAuthConfiguration.tokenEndpoint) else {
            throw AuthError.tokenExchangeFailed("Invalid Google token endpoint URL.")
        }
        var request = URLRequest(url: tokenURL)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.httpBody = configuration.buildTokenExchangeBody(code: code, codeVerifier: codeVerifier)
        request.timeoutInterval = 15

        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await URLSession.shared.data(for: request)
        } catch {
            throw AuthError.networkUnavailable
        }

        if let httpResponse = response as? HTTPURLResponse, !(200...299).contains(httpResponse.statusCode) {
            throw AuthError.tokenExchangeFailed("HTTP \(httpResponse.statusCode)")
        }

        struct TokenResponse: Decodable {
            let id_token: String?
            let error: String?
        }

        guard let decoded = try? JSONDecoder().decode(TokenResponse.self, from: data) else {
            throw AuthError.tokenExchangeFailed("Unreadable token response.")
        }
        if let err = decoded.error {
            throw AuthError.tokenExchangeFailed(err)
        }
        guard let idToken = decoded.id_token, !idToken.isEmpty else {
            throw AuthError.invalidIDToken("Google response omitted id_token.")
        }

        return try configuration.parseAndValidateIDToken(idToken)
    }
}

/// Observable authentication coordinator restoring Keychain-cached sessions offline on launch.
/// Never blocks or degrades offline protection when in Guest Mode.
@MainActor
public final class AuthSessionManager: ObservableObject {
    @Published public private(set) var currentSession: AuthSession?
    @Published public private(set) var isSigningIn: Bool = false
    @Published public var lastErrorMessage: String?

    public let registry: AuthProviderRegistry
    private let sessionStore: any SessionStoreProtocol

    public init(
        registry: AuthProviderRegistry? = nil,
        sessionStore: any SessionStoreProtocol = KeychainSessionStore()
    ) {
        self.registry = registry ?? AuthProviderRegistry()
        self.sessionStore = sessionStore
        restoreOfflineCachedSession()
    }

    public func restoreOfflineCachedSession() {
        if let cached = try? sessionStore.loadSession() {
            self.currentSession = cached
        }
    }

    public func signInWithGoogle() async {
        await signIn(with: .google)
    }

    public func signIn(with kind: AuthProviderKind) async {
        guard let provider = registry.provider(for: kind) else { return }
        isSigningIn = true
        lastErrorMessage = nil
        defer { isSigningIn = false }

        do {
            let session = try await provider.signIn()
            try? sessionStore.save(session: session)
            self.currentSession = session
            HIGHaptics.notifySuccess()
        } catch {
            self.lastErrorMessage = (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
            HIGHaptics.notifyWarning()
        }
    }

    public func signOut() async {
        if let activeKind = currentSession?.provider,
           let provider = registry.provider(for: activeKind) {
            await provider.signOut()
        }
        try? sessionStore.clearSession()
        self.currentSession = nil
        self.lastErrorMessage = nil
        HIGHaptics.impactMedium()
    }
}
