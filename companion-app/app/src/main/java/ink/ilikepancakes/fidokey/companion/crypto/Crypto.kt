package ink.ilikepancakes.fidokey.companion.crypto

import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Pairing and session crypto. Must match the firmware exactly:
 *
 *   authKey    = HKDF-SHA256(ECDH shared X, salt="esp32-fido-companion-v1",
 *                            info="auth-key", 32)
 *   AUTH proof = HMAC-SHA256(authKey,
 *                  "companion-auth-v1" || deviceNonce || appNonce)
 *   sessionKey = HKDF-SHA256(authKey, salt=deviceNonce || appNonce,
 *                            info="session", 32)
 *   frame tag  = HMAC-SHA256(sessionKey, header || payload)[0..16)
 */
object Crypto {
    private val random = SecureRandom()

    fun randomBytes(count: Int): ByteArray = ByteArray(count).also { random.nextBytes(it) }

    fun generateP256KeyPair(): KeyPair {
        val generator = KeyPairGenerator.getInstance("EC")
        generator.initialize(ECGenParameterSpec("secp256r1"), random)
        return generator.generateKeyPair()
    }

    /** Uncompressed point as X (32 bytes) || Y (32 bytes), no 0x04 prefix. */
    fun publicKeyToXY(keyPair: KeyPair): ByteArray {
        val pub = keyPair.public as ECPublicKey
        return pub.w.affineX.toFixed32() + pub.w.affineY.toFixed32()
    }

    /**
     * ECDH against the device public key (X||Y) and derive the long term
     * auth key. The ephemeral private key is used once and dropped.
     */
    fun deriveAuthKey(keyPair: KeyPair, devicePublicXY: ByteArray): ByteArray {
        require(devicePublicXY.size == 64) { "device public key must be 64 bytes" }
        val params: ECParameterSpec = (keyPair.public as ECPublicKey).params
        val point = ECPoint(
            BigInteger(1, devicePublicXY.copyOfRange(0, 32)),
            BigInteger(1, devicePublicXY.copyOfRange(32, 64)),
        )
        val devicePublic = KeyFactory.getInstance("EC")
            .generatePublic(ECPublicKeySpec(point, params))
        val agreement = KeyAgreement.getInstance("ECDH")
        agreement.init(keyPair.private)
        agreement.doPhase(devicePublic, true)
        // Java returns the X coordinate; normalize to exactly 32 bytes.
        val sharedX = agreement.generateSecret().toFixedLength(32)
        return hkdfSha256(
            ikm = sharedX,
            salt = "esp32-fido-companion-v1".toByteArray(Charsets.UTF_8),
            info = "auth-key".toByteArray(Charsets.UTF_8),
            length = 32,
        )
    }

    /** Proof sent over USB to approve a BLE PAIR_BEGIN session. */
    fun usbApproveProof(authKey: ByteArray, sessionId: ByteArray): ByteArray =
        hmacSha256(
            authKey,
            "companion-usb-approve-v1".toByteArray(Charsets.UTF_8) + sessionId,
        )

    fun authProof(authKey: ByteArray, deviceNonce: ByteArray, appNonce: ByteArray): ByteArray =
        hmacSha256(
            authKey,
            "companion-auth-v1".toByteArray(Charsets.UTF_8) + deviceNonce + appNonce,
        )

    fun deriveSessionKey(
        authKey: ByteArray,
        deviceNonce: ByteArray,
        appNonce: ByteArray,
    ): ByteArray = hkdfSha256(
        ikm = authKey,
        salt = deviceNonce + appNonce,
        info = "session".toByteArray(Charsets.UTF_8),
        length = 32,
    )

    fun frameTag(sessionKey: ByteArray, header: ByteArray, payload: ByteArray): ByteArray =
        hmacSha256(sessionKey, header + payload).copyOf(16)

    fun verifyFrameTag(
        sessionKey: ByteArray,
        header: ByteArray,
        payload: ByteArray,
        tag: ByteArray,
    ): Boolean {
        if (tag.size != 16) return false
        return MessageDigest.isEqual(frameTag(sessionKey, header, payload), tag)
    }

    fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    /** RFC 5869 HKDF with SHA-256. */
    fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
        val hashLen = 32
        val effectiveSalt = if (salt.isEmpty()) ByteArray(hashLen) else salt
        val prk = hmacSha256(effectiveSalt, ikm)
        val okm = ByteArray(length)
        var previous = ByteArray(0)
        var offset = 0
        var counter = 1
        while (offset < length) {
            previous = hmacSha256(prk, previous + info + byteArrayOf(counter.toByte()))
            val take = minOf(hashLen, length - offset)
            previous.copyInto(okm, offset, 0, take)
            offset += take
            counter++
        }
        return okm
    }

    private fun BigInteger.toFixed32(): ByteArray = toByteArray().toFixedLength(32)

    /** Left pad with zeros or strip a leading sign byte to reach [size]. */
    private fun ByteArray.toFixedLength(size: Int): ByteArray = when {
        this.size == size -> this
        this.size > size -> copyOfRange(this.size - size, this.size)
        else -> ByteArray(size - this.size) + this
    }
}
