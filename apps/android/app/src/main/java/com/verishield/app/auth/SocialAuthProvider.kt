package com.verishield.app.auth

import android.content.Context

/**
 * Canonical social identity providers supported by VeriShield's modular auth architecture.
 * Phase 1 enables GOOGLE; APPLE, FACEBOOK, and X are pre-wired and feature-flagged off for Phase 2.
 */
enum class AuthProviderId(val wireName: String, val displayLabel: String) {
    GOOGLE("google", "Google"),
    APPLE("apple", "Apple ID"),
    FACEBOOK("facebook", "Facebook"),
    X("x", "X"),
}

/**
 * Centralized feature flags controlling which identity providers are exposed in UI.
 * Matches docs/AUTH_SETUP.md: Google is active in Phase 1; Apple ID, Facebook, and X are Phase 2.
 */
data class AuthFeatureFlags(
    val enableGoogleSignIn: Boolean = true,
    val enableAppleSignIn: Boolean = false,
    val enableFacebookSignIn: Boolean = false,
    val enableXSignIn: Boolean = false,
) {
    fun isEnabled(providerId: AuthProviderId): Boolean = when (providerId) {
        AuthProviderId.GOOGLE -> enableGoogleSignIn
        AuthProviderId.APPLE -> enableAppleSignIn
        AuthProviderId.FACEBOOK -> enableFacebookSignIn
        AuthProviderId.X -> enableXSignIn
    }
}

/**
 * Authenticated user session encrypted and cached locally in Android Keystore for Airplane Mode.
 */
data class AuthSession(
    val providerId: AuthProviderId,
    val subjectId: String,
    val displayName: String,
    val email: String?,
    val avatarUrl: String?,
    val signedInAtEpochSec: Long,
    val isOfflineCached: Boolean = true,
)

/**
 * Strongly typed outcome of a social sign-in attempt.
 */
sealed interface AuthResult {
    data class Success(val session: AuthSession) : AuthResult
    data object Cancelled : AuthResult
    data class NotConfigured(val reason: String) : AuthResult
    data class ProviderDisabled(val providerId: AuthProviderId) : AuthResult
    data class Error(val message: String) : AuthResult
}

/**
 * Uniform social identity provider contract isolating platform OAuth/Credential Manager
 * details from VeriShield's offline-first state machine and Keystore cache.
 */
interface SocialAuthProvider {
    val providerId: AuthProviderId
    val displayName: String
    val isEnabled: Boolean

    suspend fun signIn(activityContext: Context): AuthResult
    suspend fun signOut(context: Context)
}

/**
 * Pre-wired Phase-2 Sign in with Apple provider (feature-flagged OFF by default).
 */
class AppleSignInProvider(
    private val featureFlags: AuthFeatureFlags = AuthFeatureFlags(),
) : SocialAuthProvider {
    override val providerId: AuthProviderId = AuthProviderId.APPLE
    override val displayName: String = "Apple ID"
    override val isEnabled: Boolean
        get() = featureFlags.isEnabled(AuthProviderId.APPLE)

    override suspend fun signIn(activityContext: Context): AuthResult {
        if (!isEnabled) return AuthResult.ProviderDisabled(providerId)
        return AuthResult.NotConfigured(
            "Sign in with Apple Web OAuth 2.0 PKCE requires an Apple Services ID. See docs/AUTH_SETUP.md.",
        )
    }

    override suspend fun signOut(context: Context) = Unit
}

/**
 * Pre-wired Phase-2 Facebook OAuth 2.0 PKCE provider (zero tracking SDK; feature-flagged OFF).
 */
class FacebookSignInProvider(
    private val featureFlags: AuthFeatureFlags = AuthFeatureFlags(),
) : SocialAuthProvider {
    override val providerId: AuthProviderId = AuthProviderId.FACEBOOK
    override val displayName: String = "Facebook"
    override val isEnabled: Boolean
        get() = featureFlags.isEnabled(AuthProviderId.FACEBOOK)

    override suspend fun signIn(activityContext: Context): AuthResult {
        if (!isEnabled) return AuthResult.ProviderDisabled(providerId)
        return AuthResult.NotConfigured(
            "Facebook OAuth 2.0 PKCE is scheduled for Phase 2. See docs/AUTH_SETUP.md.",
        )
    }

    override suspend fun signOut(context: Context) = Unit
}

/**
 * Pre-wired Phase-2 X (Twitter) OAuth 2.0 S256 PKCE provider (feature-flagged OFF).
 */
class XSignInProvider(
    private val featureFlags: AuthFeatureFlags = AuthFeatureFlags(),
) : SocialAuthProvider {
    override val providerId: AuthProviderId = AuthProviderId.X
    override val displayName: String = "X"
    override val isEnabled: Boolean
        get() = featureFlags.isEnabled(AuthProviderId.X)

    override suspend fun signIn(activityContext: Context): AuthResult {
        if (!isEnabled) return AuthResult.ProviderDisabled(providerId)
        return AuthResult.NotConfigured(
            "X OAuth 2.0 PKCE is scheduled for Phase 2. See docs/AUTH_SETUP.md.",
        )
    }

    override suspend fun signOut(context: Context) = Unit
}
