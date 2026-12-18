package ink.ilikepancakes.fidokey.companion.ble

import ink.ilikepancakes.fidokey.companion.crypto.Crypto
import ink.ilikepancakes.fidokey.companion.model.ConnectionState
import ink.ilikepancakes.fidokey.companion.model.CredentialInfo
import ink.ilikepancakes.fidokey.companion.model.DeviceException
import ink.ilikepancakes.fidokey.companion.model.DeviceStatus
import ink.ilikepancakes.fidokey.companion.model.DeviceStatusInfo
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeout

/** Result of BLE PAIR_BEGIN. The auth key is tentative until USB approval. */
data class PairBeginResult(
    val tentativeAuthKey: ByteArray,
    val sessionId: ByteArray,
    val pinSetHint: Boolean?,
)

/**
 * Protocol client on top of [BleManager]. One command at a time.
 *
 * Pairing: [pairBegin] over BLE, then USB approval (UsbPairing), then
 * [authenticate] with the now stored auth key.
 * Normal use: [authenticate] (HELLO + AUTH), then authenticated commands
 * with sequence numbers starting at 1 and a 16 byte HMAC tag per frame.
 */
class CompanionClient(
    private val ble: BleManager,
    scope: CoroutineScope,
) {
    private val commandMutex = Mutex()
    private var sessionKey: ByteArray? = null
    private var nextSequence = 1

    private class Pending(
        val command: Int,
        val sequence: Int,
        val authenticated: Boolean,
        val expectedPlainLength: Int?,
        val deferred: CompletableDeferred<ByteArray> = CompletableDeferred(),
    ) {
        var fragmentCount: Int = -1
        var fragments: Array<ByteArray?> = emptyArray()
        var received: Int = 0
    }

    @Volatile
    private var pending: Pending? = null

    init {
        scope.launch {
            ble.responses.collect { frame -> onResponseFrame(frame) }
        }
        scope.launch {
            ble.connectionState.collect { state ->
                if (state == ConnectionState.DISCONNECTED) {
                    sessionKey = null
                    nextSequence = 1
                    pending?.deferred?.completeExceptionally(
                        IllegalStateException("Bluetooth disconnected."),
                    )
                    pending = null
                }
            }
        }
    }

    val isAuthenticated: Boolean
        get() = sessionKey != null

    fun resetSession() {
        sessionKey = null
        nextSequence = 1
    }

    // -- pairing -----------------------------------------------------------

    /**
     * Step 1 of pairing. Must be called while the key is in its pairing
     * window (BOOT held until rapid blue blink). Reads the status
     * characteristic first so the UI knows whether to ask for a PIN
     * before the USB approval step.
     */
    suspend fun pairBegin(): PairBeginResult {
        resetSession()
        val pinSetHint = ble.readStatusCharacteristic()
            ?.let { Protocol.parseStatusCharacteristic(it)?.pinSet }
        val keyPair = Crypto.generateP256KeyPair()
        val appNonce = Crypto.randomBytes(16)
        val payload = Crypto.publicKeyToXY(keyPair) + appNonce
        val response = sendCommand(
            command = Protocol.CMD_PAIR_BEGIN,
            payload = payload,
            authenticated = false,
            expectedPlainLength = 81, // status + devicePub64 + sessionId16
            timeoutMs = 30_000,
        )
        checkStatus(response)
        if (response.size < 81) {
            throw IllegalStateException("Short PAIR_BEGIN response (${response.size} bytes).")
        }
        val devicePublic = response.copyOfRange(1, 65)
        val sessionId = response.copyOfRange(65, 81)
        return PairBeginResult(
            tentativeAuthKey = Crypto.deriveAuthKey(keyPair, devicePublic),
            sessionId = sessionId,
            pinSetHint = pinSetHint,
        )
    }

    // -- session auth --------------------------------------------------------

    /** HELLO + AUTH using the stored auth key. */
    suspend fun authenticate(authKey: ByteArray) {
        resetSession()
        ble.markAuthenticating()
        val appNonce = Crypto.randomBytes(16)
        val hello = sendCommand(
            command = Protocol.CMD_HELLO,
            payload = appNonce,
            authenticated = false,
            expectedPlainLength = 17, // status + deviceNonce16
            timeoutMs = 15_000,
        )
        checkStatus(hello)
        if (hello.size < 17) {
            throw IllegalStateException("Short HELLO response (${hello.size} bytes).")
        }
        val deviceNonce = hello.copyOfRange(1, 17)
        val derivedSessionKey = Crypto.deriveSessionKey(authKey, deviceNonce, appNonce)
        // The AUTH response may already be tagged with the session key;
        // accept and verify it when present, accept it untagged too.
        sessionKey = derivedSessionKey
        try {
            val auth = sendCommand(
                command = Protocol.CMD_AUTH,
                payload = Crypto.authProof(authKey, deviceNonce, appNonce),
                authenticated = false,
                expectedPlainLength = 1, // status only
                timeoutMs = 15_000,
            )
            checkStatus(auth)
        } catch (e: Exception) {
            sessionKey = null
            throw e
        }
        nextSequence = 1
        ble.markConnected()
    }

    // -- authenticated commands ----------------------------------------------

    suspend fun status(): DeviceStatusInfo {
        val payload = authenticatedCommand(Protocol.CMD_STATUS, ByteArray(0))
        return Protocol.parseStatusPayload(payload)
    }

    suspend fun startBle() {
        authenticatedCommand(Protocol.CMD_START_BLE, ByteArray(0))
    }

    suspend fun stopBle() {
        authenticatedCommand(Protocol.CMD_STOP_BLE, ByteArray(0))
    }

    /** Only works while no PIN is set. The key requires touch. */
    suspend fun setPin(pin: String) {
        authenticatedCommand(
            Protocol.CMD_SET_PIN,
            pin.toByteArray(Charsets.UTF_8),
            timeoutMs = 60_000,
        )
    }

    suspend fun listCredentials(pin: String): List<CredentialInfo> {
        val payload = authenticatedCommand(
            Protocol.CMD_LIST_CREDS,
            pin.toByteArray(Charsets.UTF_8),
            timeoutMs = 30_000,
        )
        return Protocol.parseCredentialList(payload)
    }

    suspend fun deleteCredential(pin: String, credentialId: ByteArray) {
        require(credentialId.size == 32) { "credential id must be 32 bytes" }
        val payload = pin.toByteArray(Charsets.UTF_8) + byteArrayOf(0) + credentialId
        authenticatedCommand(Protocol.CMD_DELETE_CRED, payload, timeoutMs = 60_000)
    }

    /** PIN may be empty when no PIN is set. The key requires touch. */
    suspend fun unpair(pin: String) {
        authenticatedCommand(
            Protocol.CMD_UNPAIR,
            pin.toByteArray(Charsets.UTF_8),
            timeoutMs = 60_000,
        )
        resetSession()
    }

    // -- framing -------------------------------------------------------------

    private suspend fun authenticatedCommand(
        command: Int,
        payload: ByteArray,
        timeoutMs: Long = 30_000,
    ): ByteArray {
        if (sessionKey == null) throw DeviceException(DeviceStatus.AUTH_REQUIRED)
        val response = sendCommand(
            command = command,
            payload = payload,
            authenticated = true,
            expectedPlainLength = null,
            timeoutMs = timeoutMs,
        )
        checkStatus(response)
        return response
    }

    private fun checkStatus(payload: ByteArray) {
        if (payload.isEmpty()) throw IllegalStateException("Empty response from the key.")
        val status = DeviceStatus.fromCode(payload[0].toInt() and 0xFF)
        if (status != DeviceStatus.OK) throw DeviceException(status)
    }

    private suspend fun sendCommand(
        command: Int,
        payload: ByteArray,
        authenticated: Boolean,
        expectedPlainLength: Int?,
        timeoutMs: Long,
    ): ByteArray = commandMutex.withLock {
        val sequence = if (authenticated) nextSequence++ else 0
        if (nextSequence > 0xFFFF) nextSequence = 1
        val header = Protocol.requestHeader(command, sequence)
        val frame = if (authenticated) {
            val key = sessionKey ?: throw DeviceException(DeviceStatus.AUTH_REQUIRED)
            header + payload + Crypto.frameTag(key, header, payload)
        } else {
            header + payload
        }
        val current = Pending(command, sequence, authenticated, expectedPlainLength)
        pending = current
        try {
            ble.writeFrame(frame)
            withTimeout(timeoutMs) { current.deferred.await() }
        } catch (e: TimeoutCancellationException) {
            throw IllegalStateException(
                "Timed out waiting for the key. If it is blinking, touch it and try again.",
            )
        } finally {
            if (pending === current) pending = null
        }
    }

    private fun onResponseFrame(frame: ByteArray) {
        val current = pending ?: return
        try {
            if (frame.size < 6) return
            if ((frame[0].toInt() and 0xFF) != Protocol.VERSION) return
            val command = frame[1].toInt() and 0xFF
            if (command != (current.command or 0x80)) return
            val sequence = (frame[2].toInt() and 0xFF) or
                ((frame[3].toInt() and 0xFF) shl 8)
            if (sequence != current.sequence) return
            val fragmentIndex = frame[4].toInt() and 0xFF
            val fragmentCount = frame[5].toInt() and 0xFF
            if (fragmentCount == 0 || fragmentIndex >= fragmentCount) {
                throw IllegalStateException("Invalid response fragment header.")
            }
            val header = frame.copyOfRange(0, 6)
            var chunk = frame.copyOfRange(6, frame.size)

            val key = sessionKey
            if (current.authenticated) {
                if (key == null || chunk.size < 16) {
                    throw IllegalStateException("Missing tag on authenticated response.")
                }
                val tag = chunk.copyOfRange(chunk.size - 16, chunk.size)
                chunk = chunk.copyOfRange(0, chunk.size - 16)
                if (!Crypto.verifyFrameTag(key, header, chunk, tag)) {
                    throw IllegalStateException(
                        "Response tag verification failed. Session may be out of sync; reconnect.",
                    )
                }
            } else if (fragmentCount == 1 && current.expectedPlainLength != null) {
                // Pre-auth responses carry no tag in this design. Tolerate
                // a trailing 16 byte tag anyway: a success payload is
                // exactly expectedPlainLength, an error payload is just
                // the status byte, so +16 is unambiguous. Verify it when
                // a session key is already derived (AUTH response).
                val plainLength = current.expectedPlainLength
                val statusByte = if (chunk.isNotEmpty()) chunk[0].toInt() and 0xFF else -1
                val taggedLength = when {
                    chunk.size == plainLength + 16 -> plainLength
                    statusByte != 0 && chunk.size == 17 -> 1
                    else -> null
                }
                if (taggedLength != null) {
                    val tag = chunk.copyOfRange(taggedLength, chunk.size)
                    val plain = chunk.copyOfRange(0, taggedLength)
                    if (key != null && current.command == Protocol.CMD_AUTH &&
                        !Crypto.verifyFrameTag(key, header, plain, tag)
                    ) {
                        throw IllegalStateException("AUTH response tag verification failed.")
                    }
                    chunk = plain
                }
            }

            if (current.fragmentCount == -1) {
                current.fragmentCount = fragmentCount
                current.fragments = arrayOfNulls(fragmentCount)
            } else if (current.fragmentCount != fragmentCount) {
                throw IllegalStateException("Response fragment count changed mid message.")
            }
            if (current.fragments[fragmentIndex] == null) {
                current.fragments[fragmentIndex] = chunk
                current.received++
            }
            if (current.received == current.fragmentCount) {
                var total = 0
                current.fragments.forEach { total += it?.size ?: 0 }
                val payload = ByteArray(total)
                var offset = 0
                current.fragments.forEach { fragment ->
                    fragment?.copyInto(payload, offset)
                    offset += fragment?.size ?: 0
                }
                current.deferred.complete(payload)
            }
        } catch (e: Exception) {
            current.deferred.completeExceptionally(e)
        }
    }
}
