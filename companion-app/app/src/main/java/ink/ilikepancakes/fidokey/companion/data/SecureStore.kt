package ink.ilikepancakes.fidokey.companion.data

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Stores the pairing auth key wrapped by an AES-256-GCM key that lives in
 * the Android Keystore and never leaves it. Only IV + ciphertext go into
 * SharedPreferences. Implemented manually instead of using the deprecated
 * EncryptedSharedPreferences library.
 *
 * The wrap key does not itself require user authentication: the app gates
 * launch and sensitive actions with BiometricPrompt (strong biometric or
 * device credential) instead, so decryption does not need a CryptoObject
 * round trip for every BLE reconnect.
 */
class SecureStore(context: Context) {
    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    val isPaired: Boolean
        get() = prefs.contains(KEY_CIPHERTEXT)

    var deviceAddress: String?
        get() = prefs.getString(KEY_DEVICE_ADDRESS, null)
        set(value) {
            prefs.edit().apply {
                if (value == null) remove(KEY_DEVICE_ADDRESS) else putString(KEY_DEVICE_ADDRESS, value)
            }.apply()
        }

    var deviceName: String?
        get() = prefs.getString(KEY_DEVICE_NAME, null)
        set(value) {
            prefs.edit().apply {
                if (value == null) remove(KEY_DEVICE_NAME) else putString(KEY_DEVICE_NAME, value)
            }.apply()
        }

    fun saveAuthKey(authKey: ByteArray) {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, wrapKey())
        val ciphertext = cipher.doFinal(authKey)
        prefs.edit()
            .putString(KEY_IV, Base64.encodeToString(cipher.iv, Base64.NO_WRAP))
            .putString(KEY_CIPHERTEXT, Base64.encodeToString(ciphertext, Base64.NO_WRAP))
            .apply()
    }

    /** Returns null when unpaired or when the wrapped key no longer decrypts. */
    fun loadAuthKey(): ByteArray? {
        val iv = prefs.getString(KEY_IV, null) ?: return null
        val ciphertext = prefs.getString(KEY_CIPHERTEXT, null) ?: return null
        return try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(
                Cipher.DECRYPT_MODE,
                wrapKey(),
                GCMParameterSpec(GCM_TAG_BITS, Base64.decode(iv, Base64.NO_WRAP)),
            )
            cipher.doFinal(Base64.decode(ciphertext, Base64.NO_WRAP))
        } catch (e: Exception) {
            // Keystore key invalidated (for example lock screen removed on
            // some devices). Treat as unpaired; user pairs again over USB.
            null
        }
    }

    fun clear() {
        prefs.edit().clear().apply()
        try {
            val keyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }
            if (keyStore.containsAlias(KEY_ALIAS)) keyStore.deleteEntry(KEY_ALIAS)
        } catch (e: Exception) {
            // Best effort. A leftover wrap key without ciphertext is harmless.
        }
    }

    private fun wrapKey(): SecretKey {
        val keyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }
        (keyStore.getEntry(KEY_ALIAS, null) as? KeyStore.SecretKeyEntry)?.let {
            return it.secretKey
        }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
        generator.init(
            KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build(),
        )
        return generator.generateKey()
    }

    private companion object {
        const val PREFS_NAME = "companion_pairing"
        const val KEYSTORE = "AndroidKeyStore"
        const val KEY_ALIAS = "companion_auth_key_wrap"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val GCM_TAG_BITS = 128
        const val KEY_IV = "auth_key_iv"
        const val KEY_CIPHERTEXT = "auth_key_ciphertext"
        const val KEY_DEVICE_ADDRESS = "device_address"
        const val KEY_DEVICE_NAME = "device_name"
    }
}
