package com.verishield.app.auth

import android.content.Context
import androidx.credentials.ClearCredentialStateRequest
import androidx.credentials.CredentialManager
import androidx.credentials.CustomCredential
import androidx.credentials.GetCredentialRequest
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.NoCredentialException
import com.google.android.libraries.identity.googleid.GetGoogleIdOption
import com.google.android.libraries.identity.googleid.GetSignInWithGoogleOption
import com.google.android.libraries.identity.googleid.GoogleIdTokenCredential
import com.verishield.app.R
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONObject
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

/**
 * Decoded claims extracted locally from a Google OpenID Connect JWT ID token.
 */
data class GoogleIdTokenClaims(
    val subject: String,
    val issuer: String,
    val audience: String,
    val email: String?,
    val displayName: String?,
    val pictureUrl: String?,
    val expiresAtEpochSec: Long,
)

/**
 * Pure-Kotlin RFC 7515 JWT payload parser for Google OpenID Connect ID tokens.
 * Extracts verified identity metadata completely offline after Credential Manager delivery.
 */
object GoogleIdTokenParser {
    private val VALID_ISSUERS = setOf("https://accounts.google.com", "accounts.google.com")

    fun parsePayload(idToken: String): GoogleIdTokenClaims? {
        val segments = idToken.trim().split('.')
        if (segments.size != 3 || segments[1].isBlank()) return null

        return runCatching {
            val payloadBytes = Base64.getUrlDecoder().decode(padBase64Url(segments[1]))
            val json = JSONObject(String(payloadBytes, StandardCharsets.UTF_8))
            val sub = json.optString("sub", "").trim()
            val iss = json.optString("iss", "").trim()
            val aud = json.optString("aud", "").trim()
            if (sub.isEmpty() || iss !in VALID_ISSUERS) return null

            GoogleIdTokenClaims(
                subject = sub,
                issuer = iss,
                audience = aud,
                email = json.optString("email", "").ifBlank { null },
                displayName = json.optString("name", "").ifBlank { null },
                pictureUrl = json.optString("picture", "").ifBlank { null },
                expiresAtEpochSec = json.optLong("exp", 0L),
            )
        }.getOrNull()
    }

    private fun padBase64Url(input: String): String {
        val rem = input.length % 4
        return if (rem == 0) input else input + "=".repeat(4 - rem)
    }
}

/**
 * Native AndroidX Credential Manager Google Account Sign-In provider (`GetGoogleIdOption` +
 * `GetSignInWithGoogleOption` fallback) aligned with docs/AUTH_SETUP.md.
 */
class GoogleSignInProvider(
    private val webClientIdProvider: (Context) -> String = { ctx ->
        ctx.getString(R.string.google_web_client_id)
    },
    private val featureFlags: AuthFeatureFlags = AuthFeatureFlags(),
    private val clockEpochSec: () -> Long = { System.currentTimeMillis() / 1000L },
) : SocialAuthProvider {

    override val providerId: AuthProviderId = AuthProviderId.GOOGLE
    override val displayName: String = "Google"
    override val isEnabled: Boolean
        get() = featureFlags.isEnabled(AuthProviderId.GOOGLE)

    fun isWebClientIdConfigured(clientId: String): Boolean {
        val trimmed = clientId.trim()
        return trimmed.isNotEmpty() &&
            !trimmed.startsWith("YOUR_WEB_CLIENT_ID") &&
            trimmed.endsWith(".apps.googleusercontent.com")
    }

    override suspend fun signIn(activityContext: Context): AuthResult {
        if (!isEnabled) return AuthResult.ProviderDisabled(providerId)

        val webClientId = runCatching { webClientIdProvider(activityContext) }.getOrDefault("")
        if (!isWebClientIdConfigured(webClientId)) {
            return AuthResult.NotConfigured(
                "Google Web Client ID is not configured yet. Configure res/values/auth_config.xml per docs/AUTH_SETUP.md — all offline scam shields remain 100% active in Guest Mode.",
            )
        }

        val nonce = generateHashedNonce()
        val credentialManager = CredentialManager.create(activityContext)

        val googleIdOption = GetGoogleIdOption.Builder()
            .setFilterByAuthorizedAccounts(false)
            .setServerClientId(webClientId)
            .setAutoSelectEnabled(false)
            .setNonce(nonce)
            .build()

        val request = GetCredentialRequest.Builder()
            .addCredentialOption(googleIdOption)
            .build()

        return try {
            val response = credentialManager.getCredential(
                context = activityContext,
                request = request,
            )
            extractSessionFromCredential(response.credential)
        } catch (_: GetCredentialCancellationException) {
            AuthResult.Cancelled
        } catch (_: NoCredentialException) {
            // Fallback to explicit Google Sign-In button option if no pre-authorized account was returned
            tryExplicitSignInOption(activityContext, credentialManager, webClientId, nonce)
        } catch (ex: GetCredentialException) {
            AuthResult.Error(ex.errorMessage?.toString() ?: ex.message ?: "Google Sign-In unavailable offline.")
        } catch (ex: Exception) {
            AuthResult.Error(ex.message ?: "Unable to complete Google Sign-In.")
        }
    }

    private suspend fun tryExplicitSignInOption(
        activityContext: Context,
        credentialManager: CredentialManager,
        webClientId: String,
        nonce: String,
    ): AuthResult {
        return try {
            val signInOption = GetSignInWithGoogleOption.Builder(webClientId)
                .setNonce(nonce)
                .build()
            val fallbackRequest = GetCredentialRequest.Builder()
                .addCredentialOption(signInOption)
                .build()
            val response = credentialManager.getCredential(
                context = activityContext,
                request = fallbackRequest,
            )
            extractSessionFromCredential(response.credential)
        } catch (_: GetCredentialCancellationException) {
            AuthResult.Cancelled
        } catch (ex: Exception) {
            AuthResult.Error(ex.message ?: "No Google account available. Protection stays active offline.")
        }
    }

    private fun extractSessionFromCredential(credential: androidx.credentials.Credential): AuthResult {
        if (credential is CustomCredential &&
            credential.type == GoogleIdTokenCredential.TYPE_GOOGLE_ID_TOKEN_CREDENTIAL
        ) {
            val googleCred = GoogleIdTokenCredential.createFrom(credential.data)
            val claims = GoogleIdTokenParser.parsePayload(googleCred.idToken)
            val subjectId = claims?.subject ?: googleCred.id
            val displayName = googleCred.displayName
                ?: claims?.displayName
                ?: claims?.email?.substringBefore('@')
                ?: "Google User"
            val email = claims?.email ?: googleCred.id.takeIf { it.contains('@') }
            val avatar = googleCred.profilePictureUri?.toString() ?: claims?.pictureUrl

            return AuthResult.Success(
                AuthSession(
                    providerId = AuthProviderId.GOOGLE,
                    subjectId = subjectId,
                    displayName = displayName,
                    email = email,
                    avatarUrl = avatar,
                    signedInAtEpochSec = clockEpochSec(),
                    isOfflineCached = true,
                ),
            )
        }
        return AuthResult.Error("Unexpected credential type returned by Credential Manager.")
    }

    override suspend fun signOut(context: Context) {
        runCatching {
            val credentialManager = CredentialManager.create(context)
            credentialManager.clearCredentialState(ClearCredentialStateRequest())
        }
    }

    fun generateHashedNonce(): String {
        val rawBytes = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val digest = MessageDigest.getInstance("SHA-256").digest(rawBytes)
        return digest.joinToString("") { "%02x".format(it) }
    }
}

/**
 * UI-ready authentication state. Protection is NEVER blocked regardless of signed-in vs guest mode.
 */
data class AuthUiState(
    val session: AuthSession? = null,
    val isSigningIn: Boolean = false,
    val statusNotice: String? = null,
    val featureFlags: AuthFeatureFlags = AuthFeatureFlags(),
) {
    val isSignedIn: Boolean get() = session != null
    val isGuestOfflineMode: Boolean get() = session == null
    val isProtectionEnabled: Boolean get() = true
}

/**
 * Coordinates Google Account Sign-In, Phase-2 providers, and Keystore-encrypted offline persistence.
 */
class AuthRepository(
    private val sessionStore: OfflineSessionStore,
    private val providers: Map<AuthProviderId, SocialAuthProvider>,
    private val featureFlags: AuthFeatureFlags = AuthFeatureFlags(),
) {
    private val _uiState = MutableStateFlow(
        AuthUiState(
            session = sessionStore.loadSession(),
            featureFlags = featureFlags,
        ),
    )
    val uiState: StateFlow<AuthUiState> = _uiState.asStateFlow()

    fun activeProviders(): List<SocialAuthProvider> = providers.values.filter { it.isEnabled }

    fun comingSoonProviders(): List<SocialAuthProvider> = providers.values.filter { !it.isEnabled }

    suspend fun signInWith(providerId: AuthProviderId, activityContext: Context): AuthResult {
        val provider = providers[providerId]
            ?: return AuthResult.ProviderDisabled(providerId)
        if (!provider.isEnabled) {
            return AuthResult.ProviderDisabled(providerId)
        }

        _uiState.value = _uiState.value.copy(isSigningIn = true, statusNotice = null)
        val result = provider.signIn(activityContext)
        when (result) {
            is AuthResult.Success -> {
                sessionStore.saveSession(result.session)
                _uiState.value = _uiState.value.copy(
                    session = result.session,
                    isSigningIn = false,
                    statusNotice = "Signed in and cached securely offline in Android Keystore.",
                )
            }
            is AuthResult.Cancelled -> {
                _uiState.value = _uiState.value.copy(
                    isSigningIn = false,
                    statusNotice = "Sign-in cancelled. Offline protection remains active.",
                )
            }
            is AuthResult.NotConfigured -> {
                _uiState.value = _uiState.value.copy(
                    isSigningIn = false,
                    statusNotice = result.reason,
                )
            }
            is AuthResult.ProviderDisabled -> {
                _uiState.value = _uiState.value.copy(
                    isSigningIn = false,
                    statusNotice = "${result.providerId.displayLabel} sign-in is coming in Phase 2.",
                )
            }
            is AuthResult.Error -> {
                _uiState.value = _uiState.value.copy(
                    isSigningIn = false,
                    statusNotice = result.message,
                )
            }
        }
        return result
    }

    /**
     * Allows restoring a verified session (for example from a signed-in test flow or offline restore).
     */
    fun cacheVerifiedSessionOffline(session: AuthSession) {
        sessionStore.saveSession(session)
        _uiState.value = _uiState.value.copy(
            session = session.copy(isOfflineCached = true),
            isSigningIn = false,
            statusNotice = "Cached securely offline in Android Keystore.",
        )
    }

    suspend fun signOut(context: Context) {
        val currentProvider = _uiState.value.session?.providerId
        if (currentProvider != null) {
            providers[currentProvider]?.signOut(context)
        }
        sessionStore.clearSession()
        _uiState.value = _uiState.value.copy(
            session = null,
            isSigningIn = false,
            statusNotice = "Signed out. Offline Guest Protection remains active.",
        )
    }

    companion object {
        fun createDefault(context: Context, featureFlags: AuthFeatureFlags = AuthFeatureFlags()): AuthRepository {
            val providers: Map<AuthProviderId, SocialAuthProvider> = mapOf(
                AuthProviderId.GOOGLE to GoogleSignInProvider(featureFlags = featureFlags),
                AuthProviderId.APPLE to AppleSignInProvider(featureFlags = featureFlags),
                AuthProviderId.FACEBOOK to FacebookSignInProvider(featureFlags = featureFlags),
                AuthProviderId.X to XSignInProvider(featureFlags = featureFlags),
            )
            return AuthRepository(
                sessionStore = OfflineSessionStore.createAndroid(context),
                providers = providers,
                featureFlags = featureFlags,
            )
        }
    }
}
