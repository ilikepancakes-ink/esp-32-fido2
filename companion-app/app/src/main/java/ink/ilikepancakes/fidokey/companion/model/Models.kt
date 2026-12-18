package ink.ilikepancakes.fidokey.companion.model

/** Status byte returned as the first payload byte of every device response. */
enum class DeviceStatus(val code: Int, val message: String) {
    OK(0, "OK"),
    NOT_PAIRED(1, "This phone is not paired with the key."),
    ALREADY_PAIRED(2, "The key is already paired with a phone. Unpair it first."),
    NOT_PAIRING_MODE(3, "The key is not in pairing mode. Hold BOOT until the blue LED blinks rapidly, then try again."),
    AUTH_REQUIRED(4, "The key needs an authenticated session first."),
    AUTH_FAILED(5, "Authentication failed. The stored pairing may not match this key."),
    PIN_ALREADY_SET(6, "A PIN is already set on the key."),
    PIN_INVALID(7, "That PIN was rejected by the key."),
    PIN_NOT_SET(8, "No PIN is set on the key yet."),
    UP_TIMEOUT(9, "Touch was not detected in time. Try again and touch the key when it blinks."),
    INVALID(10, "The key rejected the request as invalid."),
    NOT_FOUND(11, "Not found on the key."),
    BUSY(12, "The key is busy. Wait a moment and try again."),
    UNKNOWN(-1, "The key returned an unknown status.");

    companion object {
        fun fromCode(code: Int): DeviceStatus =
            entries.firstOrNull { it.code == code } ?: UNKNOWN
    }
}

class DeviceException(val status: DeviceStatus) : Exception(status.message)

data class DeviceStatusInfo(
    val pinSet: Boolean,
    val credentialCount: Int,
    val bleAdvertising: Boolean,
    val paired: Boolean,
    val firmwareVersion: Long,
) {
    val firmwareVersionText: String
        get() = "0x%08X".format(firmwareVersion)
}

data class CredentialInfo(
    val slot: Int,
    val credentialId: ByteArray,
    val rpId: String,
    val userName: String,
    val displayName: String,
    val credProtect: Int,
) {
    val credentialIdHex: String
        get() = credentialId.joinToString("") { "%02x".format(it) }
    val shortId: String
        get() = credentialIdHex.take(12) + "..."

    // ByteArray in a data class: give it value semantics for Compose diffing.
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is CredentialInfo) return false
        return slot == other.slot &&
            credentialId.contentEquals(other.credentialId) &&
            rpId == other.rpId &&
            userName == other.userName &&
            displayName == other.displayName &&
            credProtect == other.credProtect
    }

    override fun hashCode(): Int {
        var result = slot
        result = 31 * result + credentialId.contentHashCode()
        result = 31 * result + rpId.hashCode()
        result = 31 * result + userName.hashCode()
        result = 31 * result + displayName.hashCode()
        result = 31 * result + credProtect
        return result
    }
}

enum class ConnectionState {
    DISCONNECTED,
    SCANNING,
    CONNECTING,
    BONDING,
    AUTHENTICATING,
    CONNECTED,
}
