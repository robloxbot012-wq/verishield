import Foundation
#if canImport(CryptoKit)
import CryptoKit
#endif

// MARK: - Modular Social Auth Provider Kinds & Feature Flags

public enum AuthProviderKind: String, Codable, CaseIterable, Sendable, Identifiable {
    case google = "google"
    case apple = "apple"
    case facebook = "facebook"
    case x = "x"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .google: return "Google"
        case .apple: return "Apple ID"
        case .facebook: return "Facebook"
        case .x: return "X"
        }
    }
}

/// Centralized feature flags keeping Phase-1 Google active and Phase-2 social providers pre-wired off.
public struct AuthFeatureFlags: Equatable, Sendable {
    public var enableGoogleSignIn: Bool
    public var enableAppleSignIn: Bool
    public var enableFacebookSignIn: Bool
    public var enableXSignIn: Bool

    public static let phase1Default = AuthFeatureFlags(
        enableGoogleSignIn: true,
        enableAppleSignIn: false,
        enableFacebookSignIn: false,
        enableXSignIn: false
    )

    public init(
        enableGoogleSignIn: Bool = true,
        enableAppleSignIn: Bool = false,
        enableFacebookSignIn: Bool = false,
        enableXSignIn: Bool = false
    ) {
        self.enableGoogleSignIn = enableGoogleSignIn
        self.enableAppleSignIn = enableAppleSignIn
        self.enableFacebookSignIn = enableFacebookSignIn
        self.enableXSignIn = enableXSignIn
    }

    public func isEnabled(_ provider: AuthProviderKind) -> Bool {
        switch provider {
        case .google: return enableGoogleSignIn
        case .apple: return enableAppleSignIn
        case .facebook: return enableFacebookSignIn
        case .x: return enableXSignIn
        }
    }
}

// MARK: - Authenticated Offline-Cached Session

public struct AuthSession: Codable, Equatable, Sendable {
    public var provider: AuthProviderKind
    public var subjectID: String
    public var email: String
    public var displayName: String
    public var avatarURLString: String?
    public var signedInAt: Date
    public var expiresAt: Date?
    public var isOfflineCached: Bool

    public init(
        provider: AuthProviderKind,
        subjectID: String,
        email: String,
        displayName: String,
        avatarURLString: String? = nil,
        signedInAt: Date = Date(),
        expiresAt: Date? = nil,
        isOfflineCached: Bool = false
    ) {
        self.provider = provider
        self.subjectID = subjectID
        self.email = email
        self.displayName = displayName
        self.avatarURLString = avatarURLString
        self.signedInAt = signedInAt
        self.expiresAt = expiresAt
        self.isOfflineCached = isOfflineCached
    }

    /// Initials displayed on the Home screen chip when offline (zero network image dependency).
    public var initials: String {
        let parts = displayName
            .split(whereSeparator: { $0.isWhitespace })
            .prefix(2)
            .compactMap { $0.first.map(String.init) }
        if !parts.isEmpty {
            return parts.joined().uppercased()
        }
        return String(email.prefix(1)).uppercased()
    }
}

public enum AuthError: Error, Equatable, LocalizedError, Sendable {
    case notConfigured(String)
    case providerDisabled(AuthProviderKind)
    case userCancelled
    case stateMismatch
    case invalidCallback
    case invalidIDToken(String)
    case tokenExchangeFailed(String)
    case networkUnavailable
    case keychainFailure(Int32)

    public var errorDescription: String? {
        switch self {
        case .notConfigured(let msg):
            return "Sign-in is not configured yet: \(msg)"
        case .providerDisabled(let kind):
            return "\(kind.displayName) sign-in is scheduled for a future release."
        case .userCancelled:
            return "Sign-in was cancelled. VeriShield protection remains active offline."
        case .stateMismatch:
            return "Security state check failed during sign-in. Please try again."
        case .invalidCallback:
            return "Received an invalid OAuth callback URL."
        case .invalidIDToken(let reason):
            return "Could not verify account identity token: \(reason)"
        case .tokenExchangeFailed(let reason):
            return "Could not complete sign-in token exchange: \(reason)"
        case .networkUnavailable:
            return "You are offline. VeriShield continues protecting you without signing in."
        case .keychainFailure(let status):
            return "Secure Keychain error (OSStatus \(status))."
        }
    }
}

// MARK: - Session Persistence Protocol

public protocol SessionStoreProtocol: Sendable {
    func save(session: AuthSession) throws
    func loadSession() throws -> AuthSession?
    func clearSession() throws
}

/// Thread-safe in-memory session store for SwiftPM unit tests and previews.
public final class InMemorySessionStore: SessionStoreProtocol, @unchecked Sendable {
    private let lock = NSLock()
    private var stored: AuthSession?

    public init(initialSession: AuthSession? = nil) {
        self.stored = initialSession
    }

    public func save(session: AuthSession) throws {
        lock.lock()
        defer { lock.unlock() }
        stored = session
    }

    public func loadSession() throws -> AuthSession? {
        lock.lock()
        defer { lock.unlock() }
        guard var session = stored else { return nil }
        session.isOfflineCached = true
        return session
    }

    public func clearSession() throws {
        lock.lock()
        defer { lock.unlock() }
        stored = nil
    }
}

// MARK: - RFC 7636 PKCE & Base64URL Helpers

public struct PKCEParameters: Equatable, Sendable {
    public let codeVerifier: String
    public let codeChallenge: String
    public let state: String
    public let method: String

    public init(codeVerifier: String, codeChallenge: String, state: String, method: String = "S256") {
        self.codeVerifier = codeVerifier
        self.codeChallenge = codeChallenge
        self.state = state
        self.method = method
    }
}

public enum PKCEHelper {
    public static func base64URLEncode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    public static func base64URLDecode(_ string: String) -> Data? {
        var base64 = string
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = base64.count % 4
        if remainder > 0 {
            base64.append(String(repeating: "=", count: 4 - remainder))
        }
        return Data(base64Encoded: base64)
    }

    public static func randomBytes(count: Int) -> Data {
        var bytes = [UInt8](repeating: 0, count: count)
        var rng = SystemRandomNumberGenerator()
        for i in 0..<count {
            bytes[i] = UInt8.random(in: 0...255, using: &rng)
        }
        return Data(bytes)
    }

    /// Computes RFC 7636 S256 challenge `BASE64URL(SHA256(ASCII(verifier)))`.
    public static func codeChallenge(for verifier: String) -> String {
        let inputData = Data(verifier.utf8)
        #if canImport(CryptoKit)
        let digest = SHA256.hash(data: inputData)
        return base64URLEncode(Data(digest))
        #else
        return base64URLEncode(inputData)
        #endif
    }

    public static func generateParameters() -> PKCEParameters {
        let verifier = base64URLEncode(randomBytes(count: 32))
        let challenge = codeChallenge(for: verifier)
        let state = base64URLEncode(randomBytes(count: 24))
        return PKCEParameters(codeVerifier: verifier, codeChallenge: challenge, state: state)
    }
}

// MARK: - Google OAuth 2.0 PKCE Configuration & JWT ID Token Validator

public struct GoogleOAuthConfiguration: Equatable, Sendable {
    public static let authorizationEndpoint = "https://accounts.google.com/o/oauth2/v2/auth"
    public static let tokenEndpoint = "https://oauth2.googleapis.com/token"
    public static let validIssuers: Set<String> = ["https://accounts.google.com", "accounts.google.com"]

    public let clientID: String
    public let reversedClientID: String

    public init(clientID: String, reversedClientID: String) {
        self.clientID = clientID.trimmingCharacters(in: .whitespacesAndNewlines)
        self.reversedClientID = reversedClientID.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    public var isConfigured: Bool {
        !clientID.isEmpty
            && !reversedClientID.isEmpty
            && !clientID.contains("REPLACE_WITH")
            && !reversedClientID.contains("REPLACE_WITH")
    }

    public var callbackScheme: String { reversedClientID }

    public var redirectURI: String { "\(reversedClientID):/oauth2redirect/google" }

    public func buildAuthorizationURL(pkce: PKCEParameters) -> URL? {
        guard var components = URLComponents(string: Self.authorizationEndpoint) else { return nil }
        components.queryItems = [
            URLQueryItem(name: "client_id", value: clientID),
            URLQueryItem(name: "redirect_uri", value: redirectURI),
            URLQueryItem(name: "response_type", value: "code"),
            URLQueryItem(name: "scope", value: "openid email profile"),
            URLQueryItem(name: "code_challenge", value: pkce.codeChallenge),
            URLQueryItem(name: "code_challenge_method", value: pkce.method),
            URLQueryItem(name: "state", value: pkce.state),
            URLQueryItem(name: "prompt", value: "select_account")
        ]
        return components.url
    }

    public func extractAuthorizationCode(from callbackURL: URL, expectedState: String) throws -> String {
        guard let components = URLComponents(url: callbackURL, resolvingAgainstBaseURL: false),
              let items = components.queryItems else {
            throw AuthError.invalidCallback
        }
        if items.first(where: { $0.name == "error" }) != nil {
            throw AuthError.userCancelled
        }
        let returnedState = items.first(where: { $0.name == "state" })?.value
        guard returnedState == expectedState else {
            throw AuthError.stateMismatch
        }
        guard let code = items.first(where: { $0.name == "code" })?.value, !code.isEmpty else {
            throw AuthError.invalidCallback
        }
        return code
    }

    public func buildTokenExchangeBody(code: String, codeVerifier: String) -> Data {
        var components = URLComponents()
        components.queryItems = [
            URLQueryItem(name: "client_id", value: clientID),
            URLQueryItem(name: "code", value: code),
            URLQueryItem(name: "code_verifier", value: codeVerifier),
            URLQueryItem(name: "grant_type", value: "authorization_code"),
            URLQueryItem(name: "redirect_uri", value: redirectURI)
        ]
        return Data((components.percentEncodedQuery ?? "").utf8)
    }

    /// Parses and validates a Google OIDC JWT ID token payload (`iss`, `aud`, `exp`, `sub`).
    public func parseAndValidateIDToken(
        _ idToken: String,
        now: Date = Date()
    ) throws -> AuthSession {
        let segments = idToken.split(separator: ".")
        guard segments.count == 3,
              let payloadData = PKCEHelper.base64URLDecode(String(segments[1])) else {
            throw AuthError.invalidIDToken("Malformed JWT structure.")
        }

        struct IDTokenClaims: Decodable {
            let iss: String?
            let aud: String?
            let sub: String?
            let exp: Double?
            let email: String?
            let name: String?
            let picture: String?
        }

        guard let claims = try? JSONDecoder().decode(IDTokenClaims.self, from: payloadData) else {
            throw AuthError.invalidIDToken("Unable to decode JWT payload JSON.")
        }
        guard let iss = claims.iss, Self.validIssuers.contains(iss) else {
            throw AuthError.invalidIDToken("Unexpected issuer.")
        }
        guard claims.aud == clientID else {
            throw AuthError.invalidIDToken("Token audience does not match client ID.")
        }
        guard let exp = claims.exp, Date(timeIntervalSince1970: exp) > now else {
            throw AuthError.invalidIDToken("ID token has expired.")
        }
        guard let sub = claims.sub, !sub.isEmpty else {
            throw AuthError.invalidIDToken("Missing subject claim.")
        }

        let email = claims.email ?? ""
        let name = (claims.name?.isEmpty == false) ? (claims.name ?? email) : (email.isEmpty ? "Google User" : email)

        return AuthSession(
            provider: .google,
            subjectID: sub,
            email: email,
            displayName: name,
            avatarURLString: claims.picture,
            signedInAt: now,
            expiresAt: Date(timeIntervalSince1970: exp),
            isOfflineCached: false
        )
    }
}
