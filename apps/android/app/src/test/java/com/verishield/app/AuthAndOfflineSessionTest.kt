package com.verishield.app

import android.content.Context
import com.verishield.app.auth.AppleSignInProvider
import com.verishield.app.auth.AuthFeatureFlags
import com.verishield.app.auth.AuthProviderId
import com.verishield.app.auth.AuthRepository
import com.verishield.app.auth.AuthResult
import com.verishield.app.auth.AuthSession
import com.verishield.app.auth.FacebookSignInProvider
import com.verishield.app.auth.GoogleIdTokenParser
import com.verishield.app.auth.GoogleSignInProvider
import com.verishield.app.auth.InMemoryKeyValueStorage
import com.verishield.app.auth.JvmAesGcmSessionCipher
import com.verishield.app.auth.OfflineSessionStore
import com.verishield.app.auth.SocialAuthProvider
import com.verishield.app.auth.XSignInProvider
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.charset.StandardCharsets
import java.util.Base64

class AuthAndOfflineSessionTest {

    private class FakeGoogleProvider(
        private val resultToReturn: AuthResult,
    ) : SocialAuthProvider {
        override val providerId = AuthProviderId.GOOGLE
        override val displayName = "Google"
        override val isEnabled = true
        var signOutCalls = 0

        override suspend fun signIn(activityContext: Context): AuthResult = resultToReturn
        override suspend fun signOut(context: Context) {
            signOutCalls++
        }
    }

    @Test
    fun phase1AndPhase2ProviderFeatureFlagsMatchContract() = runTest {
        val flags = AuthFeatureFlags()
        assertTrue(flags.isEnabled(AuthProviderId.GOOGLE))
        assertFalse(flags.isEnabled(AuthProviderId.APPLE))
        assertFalse(flags.isEnabled(AuthProviderId.FACEBOOK))
        assertFalse(flags.isEnabled(AuthProviderId.X))

        val apple = AppleSignInProvider(flags)
        val facebook = FacebookSignInProvider(flags)
        val xProvider = XSignInProvider(flags)
        assertFalse(apple.isEnabled)
        assertFalse(facebook.isEnabled)
        assertFalse(xProvider.isEnabled)

        val storage = InMemoryKeyValueStorage()
        val store = OfflineSessionStore(storage, JvmAesGcmSessionCipher())
        val repo = AuthRepository(
            sessionStore = store,
            providers = mapOf(
                AuthProviderId.GOOGLE to GoogleSignInProvider(featureFlags = flags),
                AuthProviderId.APPLE to apple,
                AuthProviderId.FACEBOOK to facebook,
                AuthProviderId.X to xProvider,
            ),
            featureFlags = flags,
        )

        assertEquals(listOf(AuthProviderId.GOOGLE), repo.activeProviders().map { it.providerId })
        assertEquals(
            setOf(AuthProviderId.APPLE, AuthProviderId.FACEBOOK, AuthProviderId.X),
            repo.comingSoonProviders().map { it.providerId }.toSet(),
        )
    }

    @Test
    fun guestModeAllowsFullOfflineProtectionByDefault() {
        val storage = InMemoryKeyValueStorage()
        val store = OfflineSessionStore(storage, JvmAesGcmSessionCipher())
        val repo = AuthRepository(
            sessionStore = store,
            providers = mapOf(AuthProviderId.GOOGLE to GoogleSignInProvider()),
        )

        val state = repo.uiState.value
        assertTrue(state.isGuestOfflineMode)
        assertFalse(state.isSignedIn)
        assertTrue(state.isProtectionEnabled)
        assertNull(state.session)
    }

    @Test
    fun offlineSessionStoreEncryptsWithAesGcmAndRestoresInAirplaneMode() {
        val storage = InMemoryKeyValueStorage()
        val cipher = JvmAesGcmSessionCipher()
        val store = OfflineSessionStore(storage, cipher)

        val session = AuthSession(
            providerId = AuthProviderId.GOOGLE,
            subjectId = "google-sub-10987654321",
            displayName = "Auntie Mei",
            email = "mei.chan@example.com",
            avatarUrl = "https://lh3.googleusercontent.com/a/example",
            signedInAtEpochSec = 1_760_000_000L,
            isOfflineCached = true,
        )

        store.saveSession(session)

        // Confirm raw stored value is encrypted ciphertext (not plaintext JSON or email)
        val rawStored = storage.getString("aes_gcm_auth_session_v1")
        assertNotNull(rawStored)
        assertFalse(rawStored!!.contains("mei.chan@example.com"))
        assertFalse(rawStored.contains("google-sub-10987654321"))

        // Recreate store & AuthRepository simulating cold launch in Airplane Mode
        val restoredStore = OfflineSessionStore(storage, cipher)
        val restoredRepo = AuthRepository(
            sessionStore = restoredStore,
            providers = mapOf(AuthProviderId.GOOGLE to GoogleSignInProvider()),
        )

        val restored = restoredRepo.uiState.value.session
        assertNotNull(restored)
        assertEquals(AuthProviderId.GOOGLE, restored!!.providerId)
        assertEquals("google-sub-10987654321", restored.subjectId)
        assertEquals("Auntie Mei", restored.displayName)
        assertEquals("mei.chan@example.com", restored.email)
        assertTrue(restored.isOfflineCached)

        // Wipe session cleanly on clear
        restoredStore.clearSession()
        assertNull(restoredStore.loadSession())
    }

    @Test
    fun googleIdTokenParserExtractsValidClaimsAndRejectsUntrustedIssuer() {
        val header = Base64.getUrlEncoder().withoutPadding()
            .encodeToString("""{"alg":"RS256","typ":"JWT"}""".toByteArray(StandardCharsets.UTF_8))
        val payload = Base64.getUrlEncoder().withoutPadding()
            .encodeToString(
                """{"iss":"https://accounts.google.com","sub":"1122334455","aud":"12345.apps.googleusercontent.com","email":"elder@example.com","name":"Uncle Wing","picture":"https://example.com/p.jpg","exp":1900000000}"""
                    .toByteArray(StandardCharsets.UTF_8),
            )
        val fakeJwt = "$header.$payload.fakesig"

        val claims = GoogleIdTokenParser.parsePayload(fakeJwt)
        assertNotNull(claims)
        assertEquals("1122334455", claims!!.subject)
        assertEquals("elder@example.com", claims.email)
        assertEquals("Uncle Wing", claims.displayName)
        assertEquals("https://accounts.google.com", claims.issuer)

        // Reject untrusted issuer
        val badPayload = Base64.getUrlEncoder().withoutPadding()
            .encodeToString(
                """{"iss":"https://evil-idp.example","sub":"1122334455"}""".toByteArray(StandardCharsets.UTF_8),
            )
        assertNull(GoogleIdTokenParser.parsePayload("$header.$badPayload.sig"))
        assertNull(GoogleIdTokenParser.parsePayload("not-a-jwt"))
    }

    @Test
    fun googleWebClientIdValidationRejectsPlaceholderTemplate() {
        val provider = GoogleSignInProvider()
        assertFalse(provider.isWebClientIdConfigured(""))
        assertFalse(provider.isWebClientIdConfigured("YOUR_WEB_CLIENT_ID.apps.googleusercontent.com"))
        assertTrue(provider.isWebClientIdConfigured("1234567890-abcdef.apps.googleusercontent.com"))
    }

    @Test
    fun authRepositoryCachesSessionAndPreservesGuestProtection() = runTest {
        val storage = InMemoryKeyValueStorage()
        val store = OfflineSessionStore(storage, JvmAesGcmSessionCipher())
        val expectedSession = AuthSession(
            providerId = AuthProviderId.GOOGLE,
            subjectId = "sub-42",
            displayName = "Grandma Lam",
            email = "lam@example.com",
            avatarUrl = null,
            signedInAtEpochSec = 1_760_000_000L,
        )
        val fakeGoogle = FakeGoogleProvider(AuthResult.Success(expectedSession))
        val repo = AuthRepository(
            sessionStore = store,
            providers = mapOf(
                AuthProviderId.GOOGLE to fakeGoogle,
                AuthProviderId.APPLE to AppleSignInProvider(),
            ),
        )

        repo.cacheVerifiedSessionOffline(expectedSession)
        assertTrue(repo.uiState.value.isSignedIn)
        assertEquals("Grandma Lam", repo.uiState.value.session?.displayName)
        assertEquals("Grandma Lam", store.loadSession()?.displayName)
        assertTrue(repo.uiState.value.isProtectionEnabled)
    }
}
