package com.verishield.app.auth

import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import org.json.JSONObject
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Encryption envelope abstraction so Android Keystore AES-256-GCM runs in production
 * while JVM unit tests can exercise real AES-256-GCM without Android framework mocks.
 */
interface SessionCipher {
    fun encrypt(plaintext: ByteArray): EncryptedPayload
    fun decrypt(payload: EncryptedPayload): ByteArray
    fun deleteKey() {}
}

data class EncryptedPayload(
    val iv: ByteArray,
    val ciphertext: ByteArray,
)

interface KeyValueStorage {
    fun getString(key: String): String?
    fun putString(key: String, value: String)
    fun remove(key: String)
}

/**
 * Hardware-backed Android Keystore AES-256-GCM cipher (TEE / StrongBox when available).
 */
class AndroidKeystoreAesGcmCipher(
    private val keyAlias: String = DEFAULT_KEY_ALIAS,
) : SessionCipher {

    override fun encrypt(plaintext: ByteArray): EncryptedPayload {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateSecretKey())
        val ciphertext = cipher.doFinal(plaintext)
        return EncryptedPayload(iv = cipher.iv.copyOf(), ciphertext = ciphertext)
    }

    override fun decrypt(payload: EncryptedPayload): ByteArray {
        val key = getExistingSecretKey()
            ?: throw IllegalStateException("Keystore session key not found")
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, payload.iv))
        return cipher.doFinal(payload.ciphertext)
    }

    override fun deleteKey() {
        runCatching {
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (keyStore.containsAlias(keyAlias)) {
                keyStore.deleteEntry(keyAlias)
            }
        }
    }

    private fun getExistingSecretKey(): SecretKey? {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        return keyStore.getKey(keyAlias, null) as? SecretKey
    }

    private fun getOrCreateSecretKey(): SecretKey {
        getExistingSecretKey()?.let { return it }
        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            keyAlias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        keyGenerator.init(spec)
        return keyGenerator.generateKey()
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_TAG_BITS = 128
        const val DEFAULT_KEY_ALIAS = "verishield_auth_session_aes256_gcm"
    }
}

/**
 * Standard JVM AES-256-GCM cipher used for pure unit testing and fallback safety.
 */
class JvmAesGcmSessionCipher(
    private val secretKey: SecretKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey(),
) : SessionCipher {
    private val random = SecureRandom()

    override fun encrypt(plaintext: ByteArray): EncryptedPayload {
        val iv = ByteArray(12).also { random.nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, secretKey, GCMParameterSpec(128, iv))
        return EncryptedPayload(iv = iv, ciphertext = cipher.doFinal(plaintext))
    }

    override fun decrypt(payload: EncryptedPayload): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(128, payload.iv))
        return cipher.doFinal(payload.ciphertext)
    }
}

class SharedPrefsKeyValueStorage(
    private val prefs: SharedPreferences,
) : KeyValueStorage {
    override fun getString(key: String): String? = prefs.getString(key, null)

    override fun putString(key: String, value: String) {
        prefs.edit().putString(key, value).apply()
    }

    override fun remove(key: String) {
        prefs.edit().remove(key).apply()
    }
}

class InMemoryKeyValueStorage : KeyValueStorage {
    private val map = LinkedHashMap<String, String>()
    override fun getString(key: String): String? = map[key]
    override fun putString(key: String, value: String) {
        map[key] = value
    }

    override fun remove(key: String) {
        map.remove(key)
    }
}

/**
 * Encrypts and stores the signed-in [AuthSession] locally using AES-256-GCM so VeriShield
 * stays seamlessly authenticated in Airplane Mode with zero network traffic.
 */
class OfflineSessionStore(
    private val storage: KeyValueStorage,
    private val cipher: SessionCipher,
) {
    fun saveSession(session: AuthSession) {
        val json = JSONObject().apply {
            put("provider_id", session.providerId.wireName)
            put("subject_id", session.subjectId)
            put("display_name", session.displayName)
            put("email", session.email ?: JSONObject.NULL)
            put("avatar_url", session.avatarUrl ?: JSONObject.NULL)
            put("signed_in_at", session.signedInAtEpochSec)
        }.toString()

        val encrypted = cipher.encrypt(json.toByteArray(StandardCharsets.UTF_8))
        val encoded = Base64.getEncoder().encodeToString(encrypted.iv) +
            "." +
            Base64.getEncoder().encodeToString(encrypted.ciphertext)
        storage.putString(KEY_ENCRYPTED_SESSION, encoded)
    }

    fun loadSession(): AuthSession? {
        val raw = storage.getString(KEY_ENCRYPTED_SESSION) ?: return null
        val parts = raw.split('.')
        if (parts.size != 2) return null

        return runCatching {
            val iv = Base64.getDecoder().decode(parts[0])
            val ciphertext = Base64.getDecoder().decode(parts[1])
            val plaintext = cipher.decrypt(EncryptedPayload(iv = iv, ciphertext = ciphertext))
            val obj = JSONObject(String(plaintext, StandardCharsets.UTF_8))

            val providerWire = obj.optString("provider_id", "google")
            val provider = AuthProviderId.entries.firstOrNull { it.wireName == providerWire }
                ?: AuthProviderId.GOOGLE
            val sub = obj.optString("subject_id", "")
            val name = obj.optString("display_name", "")
            if (sub.isBlank() || name.isBlank()) return null

            AuthSession(
                providerId = provider,
                subjectId = sub,
                displayName = name,
                email = if (obj.isNull("email")) null else obj.optString("email", "").ifBlank { null },
                avatarUrl = if (obj.isNull("avatar_url")) null else obj.optString("avatar_url", "").ifBlank { null },
                signedInAtEpochSec = obj.optLong("signed_in_at", 0L),
                isOfflineCached = true,
            )
        }.getOrNull()
    }

    fun clearSession() {
        storage.remove(KEY_ENCRYPTED_SESSION)
        cipher.deleteKey()
    }

    companion object {
        private const val PREFS_NAME = "verishield_secure_session"
        private const val KEY_ENCRYPTED_SESSION = "aes_gcm_auth_session_v1"

        fun createAndroid(context: Context): OfflineSessionStore {
            val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            return OfflineSessionStore(
                storage = SharedPrefsKeyValueStorage(prefs),
                cipher = AndroidKeystoreAesGcmCipher(),
            )
        }
    }
}
