package ink.ilikepancakes.fidokey.companion.ble

import ink.ilikepancakes.fidokey.companion.model.CredentialInfo
import ink.ilikepancakes.fidokey.companion.model.DeviceStatusInfo
import java.util.UUID

/**
 * BLE companion protocol, on an encrypted bonded link. Pairing starts
 * here with PAIR_BEGIN but is only approved over USB (see
 * usb/UsbPairing.kt). Neither step is WebAuthn and no passkey or
 * resident credential is created by pairing.
 *
 * Service:        8f2e0001-5c3a-4d1e-9a77-2b6f0c1d4e50
 * Command char:   8f2e0002-... (write)
 * Response char:  8f2e0003-... (notify)
 * Status char:    8f2e0004-... (read / notify)
 * Device name:    esp32-fido-key
 *
 * Request frame:  [ver=1][cmd][seq u16 LE][payload][tag16 if authenticated]
 * Response frame: [ver=1][cmd | 0x80][seq u16 LE][frag_idx u8]
 *                 [frag_count u8][payload chunk][tag16 if authenticated]
 * Fragment payload chunks concatenate in frag_idx order to the full
 * response payload, whose first byte is a status code. tag16 is
 * HMAC-SHA256(sessionKey, header || payload)[0..16), where header is the
 * 4 byte request header or the 6 byte response header.
 *
 * HELLO and AUTH run before a session key exists, so their frames carry
 * no tag. The parser also tolerates a trailing 16 byte tag on those
 * responses in case the firmware sends one anyway.
 */
object Protocol {
    val SERVICE_UUID: UUID = UUID.fromString("8f2e0001-5c3a-4d1e-9a77-2b6f0c1d4e50")
    val COMMAND_UUID: UUID = UUID.fromString("8f2e0002-5c3a-4d1e-9a77-2b6f0c1d4e50")
    val RESPONSE_UUID: UUID = UUID.fromString("8f2e0003-5c3a-4d1e-9a77-2b6f0c1d4e50")
    val STATUS_UUID: UUID = UUID.fromString("8f2e0004-5c3a-4d1e-9a77-2b6f0c1d4e50")
    val CCCD_UUID: UUID = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")

    const val DEVICE_NAME = "esp32-fido-key"
    const val VERSION = 1

    // PAIR_BEGIN payload: appPub64 || appNonce16.
    // Response payload: status || devicePub64 || sessionId16.
    // The auth key derived from this exchange is tentative until the
    // USB approval step succeeds; only then is it stored.
    const val CMD_PAIR_BEGIN = 0x01
    const val CMD_HELLO = 0x02
    const val CMD_AUTH = 0x03
    const val CMD_STATUS = 0x10
    const val CMD_START_BLE = 0x11
    const val CMD_STOP_BLE = 0x12
    const val CMD_SET_PIN = 0x13
    const val CMD_LIST_CREDS = 0x14
    const val CMD_DELETE_CRED = 0x15
    const val CMD_UNPAIR = 0x16

    fun requestHeader(command: Int, sequence: Int): ByteArray = byteArrayOf(
        VERSION.toByte(),
        command.toByte(),
        (sequence and 0xFF).toByte(),
        ((sequence shr 8) and 0xFF).toByte(),
    )

    /** STATUS payload after the status byte. */
    fun parseStatusPayload(payload: ByteArray): DeviceStatusInfo {
        require(payload.size >= 9) { "short STATUS payload (${payload.size} bytes)" }
        return DeviceStatusInfo(
            pinSet = payload[1].toInt() != 0,
            credentialCount = payload[2].toInt() and 0xFF,
            bleAdvertising = payload[3].toInt() != 0,
            paired = payload[4].toInt() != 0,
            firmwareVersion = readU32Le(payload, 5),
        )
    }

    /**
     * Status characteristic value. Firmware sends ONE flags byte:
     * bit0 paired, bit1 pairing window open, bit2 PIN set,
     * bit3 FIDO BLE advertising enabled. Older 8/9 byte STATUS-shaped
     * values are also accepted. Returns null for anything else; the
     * STATUS command stays authoritative for credential count and
     * firmware version (reported as 0 here for the flags form).
     */
    fun parseStatusCharacteristic(value: ByteArray): DeviceStatusInfo? = try {
        when (value.size) {
            1 -> {
                val flags = value[0].toInt() and 0xFF
                DeviceStatusInfo(
                    pinSet = flags and 0x04 != 0,
                    credentialCount = 0,
                    bleAdvertising = flags and 0x08 != 0,
                    paired = flags and 0x01 != 0,
                    firmwareVersion = 0,
                )
            }
            8 -> parseStatusPayload(byteArrayOf(0) + value)
            9 -> parseStatusPayload(value)
            else -> null
        }
    } catch (e: Exception) {
        null
    }

    /** LIST_CREDS payload after the status byte. */
    fun parseCredentialList(payload: ByteArray): List<CredentialInfo> {
        val reader = Reader(payload)
        reader.skip(1) // status byte, already checked by the caller
        val count = reader.u8()
        val credentials = mutableListOf<CredentialInfo>()
        repeat(count) {
            val slot = reader.u8()
            val credentialId = reader.bytes(32)
            val rpId = reader.lengthPrefixedString()
            val userName = reader.lengthPrefixedString()
            val displayName = reader.lengthPrefixedString()
            val credProtect = reader.u8()
            credentials += CredentialInfo(
                slot = slot,
                credentialId = credentialId,
                rpId = rpId,
                userName = userName,
                displayName = displayName,
                credProtect = credProtect,
            )
        }
        return credentials
    }

    private fun readU32Le(bytes: ByteArray, offset: Int): Long =
        (bytes[offset].toLong() and 0xFF) or
            ((bytes[offset + 1].toLong() and 0xFF) shl 8) or
            ((bytes[offset + 2].toLong() and 0xFF) shl 16) or
            ((bytes[offset + 3].toLong() and 0xFF) shl 24)

    private class Reader(private val bytes: ByteArray) {
        private var offset = 0

        fun skip(count: Int) {
            ensure(count)
            offset += count
        }

        fun u8(): Int {
            ensure(1)
            return bytes[offset++].toInt() and 0xFF
        }

        fun bytes(count: Int): ByteArray {
            ensure(count)
            val out = bytes.copyOfRange(offset, offset + count)
            offset += count
            return out
        }

        fun lengthPrefixedString(): String {
            val length = u8()
            return bytes(length).toString(Charsets.UTF_8)
        }

        private fun ensure(count: Int) {
            require(offset + count <= bytes.size) {
                "truncated credential list at offset $offset"
            }
        }
    }
}
