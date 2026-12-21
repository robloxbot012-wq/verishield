import AuthenticationServices
import Foundation
import VeriShieldKit

/// Modular identity provider contract isolating UI state and offline Keychain storage
/// from specific OAuth/OIDC or Apple Sign-In implementations.
@MainActor
public protocol SocialAuthProvider: AnyObject {
    var providerKind: AuthProviderKind { get }
    var isEnabled: Bool { get }
    func signIn() async throws -> AuthSession
    func signOut() async
}

/// Registry holding Phase-1 active providers (Google) and Phase-2 pre-wired providers
/// (Apple ID, Facebook, X) controlled cleanly via `AuthFeatureFlags`.
@MainActor
public final class AuthProviderRegistry {
    public let flags: AuthFeatureFlags
    private let providers: [AuthProviderKind: any SocialAuthProvider]

    public init(
        flags: AuthFeatureFlags = .phase1Default,
        googleProvider: GoogleAuthProvider? = nil
    ) {
        self.flags = flags
        self.providers = [
            .google: googleProvider ?? GoogleAuthProvider(isEnabled: flags.enableGoogleSignIn),
            .apple: AppleSignInProvider(isEnabled: flags.enableAppleSignIn),
            .facebook: Phase2OAuthProviderStub(kind: .facebook, isEnabled: flags.enableFacebookSignIn),
            .x: Phase2OAuthProviderStub(kind: .x, isEnabled: flags.enableXSignIn)
        ]
    }

    public func provider(for kind: AuthProviderKind) -> (any SocialAuthProvider)? {
        providers[kind]
    }

    public var enabledProviders: [any SocialAuthProvider] {
        AuthProviderKind.allCases.compactMap { kind in
            guard let p = providers[kind], p.isEnabled else { return nil }
            return p
        }
    }

    public var upcomingProviders: [AuthProviderKind] {
        AuthProviderKind.allCases.filter { !flags.isEnabled($0) }
    }
}

/// Phase-2 pre-wired native Sign in with Apple (`AuthenticationServices`) architecture.
/// Feature-flagged OFF in Phase 1 (`AuthFeatureFlags.phase1Default.enableAppleSignIn == false`).
@MainActor
public final class AppleSignInProvider: NSObject, SocialAuthProvider {
    public let providerKind: AuthProviderKind = .apple
    public let isEnabled: Bool

    public init(isEnabled: Bool = false) {
        self.isEnabled = isEnabled
        super.init()
    }

    public func signIn() async throws -> AuthSession {
        guard isEnabled else {
            throw AuthError.providerDisabled(.apple)
        }
        // Pre-wired ASAuthorizationAppleIDProvider request builder ready for Phase-2 rollout.
        let request = ASAuthorizationAppleIDProvider().createRequest()
        request.requestedScopes = [.fullName, .email]
        _ = request
        throw AuthError.notConfigured("Enable com.apple.developer.applesignin capability in Phase 2.")
    }

    public func signOut() async {
        // Apple ID session revocation is cleared locally via KeychainSessionStore.
    }
}

/// Phase-2 pre-wired OAuth 2.0 PKCE provider stub for Facebook and X (feature-flagged OFF).
@MainActor
public final class Phase2OAuthProviderStub: SocialAuthProvider {
    public let providerKind: AuthProviderKind
    public let isEnabled: Bool

    public init(kind: AuthProviderKind, isEnabled: Bool = false) {
        self.providerKind = kind
        self.isEnabled = isEnabled
    }

    public func signIn() async throws -> AuthSession {
        guard isEnabled else {
            throw AuthError.providerDisabled(providerKind)
        }
        throw AuthError.notConfigured("Register \(providerKind.displayName) PKCE credentials in Phase 2.")
    }

    public func signOut() async {}
}
