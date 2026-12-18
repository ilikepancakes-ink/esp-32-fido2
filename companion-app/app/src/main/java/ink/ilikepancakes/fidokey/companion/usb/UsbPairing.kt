package ink.ilikepancakes.fidokey.companion.usb

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbEndpoint
import android.hardware.usb.UsbInterface
import android.hardware.usb.UsbManager
import android.hardware.usb.UsbRequest
import java.nio.ByteBuffer
import android.os.Build
import ink.ilikepancakes.fidokey.companion.crypto.Crypto
import ink.ilikepancakes.fidokey.companion.model.DeviceException
import ink.ilikepancakes.fidokey.companion.model.DeviceStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlin.coroutines.resume

/**
 * USB approval step of companion pairing. Pairing order:
 *   1. BLE PAIR_BEGIN exchanges P-256 public keys and returns a
 *      sessionId. The derived auth key is tentative at that point.
 *   2. The user plugs the key into the phone over USB OTG. Physical
 *      possession plus this exchange approves that exact BLE session.
 *   3. If a PIN is set on the key, the PIN is included here and checked
 *      by the device against its PIN verifier (ClientPIN style check
 *      inside this custom protocol; this is not FIDO auth).
 * This is NOT WebAuthn / passkey enrollment: no passkey and no resident
 * credential is created. The device stores the companion pairing only
 * after session, proof, PIN and touch all check out.
 *
 * Transport: CTAPHID on the HID interface (VID 0x303A, PID 0x4001,
 * usage page 0xF1D0), 64 byte reports, no report ID.
 *   INIT:      broadcast CID 0xFFFFFFFF, cmd 0x86, 8 byte nonce.
 *              Response echoes the nonce and assigns a channel ID.
 *   Vendor:    cmd 0x41 (wire byte 0xC1), payload =
 *              sessionId16 || proof32 || pinLen u8 || pin UTF-8, where
 *              proof = HMAC-SHA256(authKey,
 *                        "companion-usb-approve-v1" || sessionId).
 *              Response payload = 1 byte status.
 *   Init report:         [CID 4B BE][cmd | 0x80][len hi][len lo][57 bytes]
 *   Continuation report: [CID 4B BE][seq][59 bytes]
 */
object UsbPairing {
    const val VENDOR_ID = 0x303A
    const val PRODUCT_ID = 0x4001

    private const val ACTION_USB_PERMISSION =
        "ink.ilikepancakes.fidokey.companion.USB_PERMISSION"
    private const val REPORT_SIZE = 64
    private const val INIT_PAYLOAD = REPORT_SIZE - 7
    private const val CONT_PAYLOAD = REPORT_SIZE - 5
    private const val BROADCAST_CID = 0xFFFFFFFFL
    private const val CMD_INIT = 0x06
    private const val CMD_VENDOR_APPROVE = 0x41
    private const val CMD_ERROR = 0x3F
    private const val CMD_KEEPALIVE = 0x3B

    fun findDevice(context: Context): UsbDevice? {
        val manager = context.getSystemService(Context.USB_SERVICE) as UsbManager
        return manager.deviceList.values.firstOrNull {
            it.vendorId == VENDOR_ID && it.productId == PRODUCT_ID
        }
    }

    fun hasPermission(context: Context, device: UsbDevice): Boolean {
        val manager = context.getSystemService(Context.USB_SERVICE) as UsbManager
        return manager.hasPermission(device)
    }

    suspend fun requestPermission(context: Context, device: UsbDevice): Boolean {
        if (hasPermission(context, device)) return true
        val manager = context.getSystemService(Context.USB_SERVICE) as UsbManager
        return suspendCancellableCoroutine { continuation ->
            val receiver = object : BroadcastReceiver() {
                override fun onReceive(ctx: Context, intent: Intent) {
                    if (intent.action != ACTION_USB_PERMISSION) return
                    try {
                        ctx.unregisterReceiver(this)
                    } catch (e: IllegalArgumentException) {
                        // Already unregistered.
                    }
                    val granted = intent.getBooleanExtra(
                        UsbManager.EXTRA_PERMISSION_GRANTED,
                        false,
                    )
                    if (continuation.isActive) continuation.resume(granted)
                }
            }
            val filter = IntentFilter(ACTION_USB_PERMISSION)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                context.registerReceiver(receiver, filter, Context.RECEIVER_EXPORTED)
            } else {
                @Suppress("UnspecifiedRegisterReceiverFlag")
                context.registerReceiver(receiver, filter)
            }
            continuation.invokeOnCancellation {
                try {
                    context.unregisterReceiver(receiver)
                } catch (e: IllegalArgumentException) {
                    // Already unregistered.
                }
            }
            val pendingIntent = PendingIntent.getBroadcast(
                context,
                0,
                Intent(ACTION_USB_PERMISSION).setPackage(context.packageName),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
            )
            manager.requestPermission(device, pendingIntent)
        }
    }

    /**
     * Approves a BLE PAIR_BEGIN session over USB. [pin] is null or empty
     * when no PIN is set on the key. Throws [DeviceException] for a
     * device status byte, or [IllegalStateException] for transport
     * problems. Returns normally only when the device stored the pairing.
     */
    suspend fun approvePairing(
        context: Context,
        device: UsbDevice,
        sessionId: ByteArray,
        authKey: ByteArray,
        pin: String?,
    ) {
        require(sessionId.size == 16) { "sessionId must be 16 bytes" }
        val pinBytes = pin?.toByteArray(Charsets.UTF_8) ?: ByteArray(0)
        require(pinBytes.size <= 255) { "PIN too long" }
        val payload = sessionId +
            Crypto.usbApproveProof(authKey, sessionId) +
            byteArrayOf(pinBytes.size.toByte()) +
            pinBytes
        withContext(Dispatchers.IO) {
            val manager = context.getSystemService(Context.USB_SERVICE) as UsbManager
            val connection = manager.openDevice(device)
                ?: throw IllegalStateException(
                    "Could not open the key over USB. Grant USB permission and try again.",
                )
            try {
                val channel = openChannel(device, connection)
                try {
                    val cid = try {
                        ctaphidInit(channel)
                    } catch (e: IllegalStateException) {
                        throw IllegalStateException("USB INIT stage failed: ${e.message}")
                    }
                    // Long timeout: PIN check takes ~6s, then the device
                    // waits up to 30s for touch and sends keepalives.
                    val response = try {
                        transact(channel, cid, CMD_VENDOR_APPROVE, payload, 90_000)
                    } catch (e: IllegalStateException) {
                        throw IllegalStateException(
                            "USB approval stage failed: ${e.message} " +
                                "Touch BOOT once when the LED is solid blue.",
                        )
                    }
                    if (response.isEmpty()) {
                        throw IllegalStateException("Empty approval response from the key.")
                    }
                    val status = DeviceStatus.fromCode(response[0].toInt() and 0xFF)
                    if (status != DeviceStatus.OK) throw DeviceException(status)
                } finally {
                    channel.close()
                }
            } finally {
                connection.close()
            }
        }
    }

    // -- channel setup -----------------------------------------------------

    private class Channel(
        val connection: UsbDeviceConnection,
        val usbInterface: UsbInterface,
        val endpointIn: UsbEndpoint,
        val endpointOut: UsbEndpoint?,
    ) {
        fun close() {
            try {
                connection.releaseInterface(usbInterface)
            } catch (e: Exception) {
                // Device may already be unplugged.
            }
        }
    }

    private fun openChannel(device: UsbDevice, connection: UsbDeviceConnection): Channel {
        // Prefer the HID interface (class 3) that has an IN endpoint; fall
        // back to any interface with interrupt or bulk IN/OUT endpoints.
        val candidates = (0 until device.interfaceCount)
            .map { device.getInterface(it) }
            .sortedByDescending { it.interfaceClass == UsbConstants.USB_CLASS_HID }
        for (usbInterface in candidates) {
            var endpointIn: UsbEndpoint? = null
            var endpointOut: UsbEndpoint? = null
            for (i in 0 until usbInterface.endpointCount) {
                val endpoint = usbInterface.getEndpoint(i)
                val usable = endpoint.type == UsbConstants.USB_ENDPOINT_XFER_INT ||
                    endpoint.type == UsbConstants.USB_ENDPOINT_XFER_BULK
                if (!usable) continue
                if (endpoint.direction == UsbConstants.USB_DIR_IN && endpointIn == null) {
                    endpointIn = endpoint
                }
                if (endpoint.direction == UsbConstants.USB_DIR_OUT && endpointOut == null) {
                    endpointOut = endpoint
                }
            }
            val input = endpointIn ?: continue
            // force = true detaches any kernel driver bound to the interface.
            if (connection.claimInterface(usbInterface, true)) {
                return Channel(connection, usbInterface, input, endpointOut)
            }
        }
        throw IllegalStateException(
            "No usable HID interface on the key. Unplug it, plug it back in, and try again.",
        )
    }

    // -- CTAPHID -----------------------------------------------------------

    private fun ctaphidInit(channel: Channel): Long {
        val nonce = Crypto.randomBytes(8)
        val response = transact(channel, BROADCAST_CID, CMD_INIT, nonce, 10_000)
        if (response.size < 17) {
            throw IllegalStateException("Short CTAPHID INIT response (${response.size} bytes).")
        }
        if (!response.copyOfRange(0, 8).contentEquals(nonce)) {
            throw IllegalStateException("CTAPHID INIT nonce mismatch.")
        }
        // Bytes 8..12 are the assigned channel ID, big endian.
        return ((response[8].toLong() and 0xFF) shl 24) or
            ((response[9].toLong() and 0xFF) shl 16) or
            ((response[10].toLong() and 0xFF) shl 8) or
            (response[11].toLong() and 0xFF)
    }

    /** Sends one CTAPHID message and returns the response payload. */
    private fun transact(
        channel: Channel,
        cid: Long,
        command: Int,
        payload: ByteArray,
        timeoutMs: Long,
    ): ByteArray {
        writeMessage(channel, cid, command, payload)
        return readMessage(channel, cid, command, timeoutMs)
    }

    private fun writeMessage(
        channel: Channel,
        cid: Long,
        command: Int,
        payload: ByteArray,
    ) {
        var offset = 0
        var sequence = 0
        var first = true
        while (first || offset < payload.size) {
            val report = ByteArray(REPORT_SIZE)
            writeCid(report, cid)
            val capacity: Int
            if (first) {
                report[4] = (command or 0x80).toByte()
                report[5] = (payload.size shr 8).toByte()
                report[6] = payload.size.toByte()
                capacity = INIT_PAYLOAD
                payload.copyInto(
                    report,
                    destinationOffset = 7,
                    startIndex = 0,
                    endIndex = minOf(capacity, payload.size),
                )
                offset = minOf(capacity, payload.size)
                first = false
            } else {
                report[4] = sequence.toByte()
                sequence++
                capacity = CONT_PAYLOAD
                val end = minOf(offset + capacity, payload.size)
                payload.copyInto(report, destinationOffset = 5, startIndex = offset, endIndex = end)
                offset = end
            }
            writeReport(channel, report)
        }
    }

    private fun readMessage(
        channel: Channel,
        cid: Long,
        expectedCommand: Int,
        timeoutMs: Long,
    ): ByteArray {
        var deadline = System.currentTimeMillis() + timeoutMs
        var result: ByteArray? = null
        var received = 0
        var expectedSequence = 0
        while (true) {
            val remaining = deadline - System.currentTimeMillis()
            if (remaining <= 0) {
                throw IllegalStateException("Timed out waiting for the key over USB.")
            }
            val report = readReport(channel, remaining.toInt().coerceAtMost(5_000))
                ?: continue
            if (readCid(report) != cid) continue // Another channel; ignore.
            val byte4 = report[4].toInt() and 0xFF
            if (result == null) {
                // Init report.
                if (byte4 and 0x80 == 0) continue
                val command = byte4 and 0x7F
                when (command) {
                    CMD_KEEPALIVE -> {
                        // Device is working (PIN check / touch wait).
                        deadline = System.currentTimeMillis() + 45_000
                        continue
                    }
                    CMD_ERROR -> {
                        val code = if (report.size > 7) report[7].toInt() and 0xFF else -1
                        throw IllegalStateException(
                            "The key returned CTAPHID error 0x%02X.".format(code),
                        )
                    }
                    expectedCommand -> {
                        val length = ((report[5].toInt() and 0xFF) shl 8) or
                            (report[6].toInt() and 0xFF)
                        result = ByteArray(length)
                        val take = minOf(INIT_PAYLOAD, length)
                        report.copyInto(result, 0, 7, 7 + take)
                        received = take
                        if (received >= length) return result
                    }
                    else -> continue
                }
            } else {
                // Continuation report.
                if (byte4 != expectedSequence) {
                    throw IllegalStateException("Out of order CTAPHID continuation report.")
                }
                expectedSequence++
                val take = minOf(CONT_PAYLOAD, result.size - received)
                report.copyInto(result, received, 5, 5 + take)
                received += take
                if (received >= result.size) return result
            }
        }
    }

    // The FIDO HID endpoints are interrupt endpoints. Android
    // bulkTransfer is only defined for bulk endpoints and returns -1
    // on interrupt endpoints on many devices, which made the approval
    // stage time out with no response ever read. Use UsbRequest for
    // interrupt endpoints, bulkTransfer only for bulk endpoints.
    private fun writeReport(channel: Channel, report: ByteArray) {
        val connection = channel.connection
        val endpointOut = channel.endpointOut
        val written = when {
            endpointOut == null -> {
                // No OUT endpoint: HID SET_REPORT control transfer.
                connection.controlTransfer(
                    0x21, 0x09, 0x0200, channel.usbInterface.id,
                    report, report.size, 5_000,
                )
            }
            endpointOut.type == UsbConstants.USB_ENDPOINT_XFER_INT -> {
                val buffer = ByteBuffer.allocateDirect(report.size)
                buffer.put(report)
                buffer.rewind()
                val request = UsbRequest()
                try {
                    if (!request.initialize(connection, endpointOut) ||
                        !request.queue(buffer)
                    ) {
                        -1
                    } else {
                        val done = connection.requestWait(5_000)
                        if (done === request) report.size else -1
                    }
                } finally {
                    request.close()
                }
            }
            else -> connection.bulkTransfer(
                endpointOut, report, report.size, 5_000,
            )
        }
        if (written < 0) {
            throw IllegalStateException("USB write to the key failed. Is it still plugged in?")
        }
    }

    private fun readReport(channel: Channel, timeoutMs: Int): ByteArray? {
        val connection = channel.connection
        val endpoint = channel.endpointIn
        val raw: ByteArray
        val read: Int
        if (endpoint.type == UsbConstants.USB_ENDPOINT_XFER_INT) {
            val buffer = ByteBuffer.allocateDirect(REPORT_SIZE + 1)
            val request = UsbRequest()
            try {
                if (!request.initialize(connection, endpoint) ||
                    !request.queue(buffer)
                ) {
                    return null
                }
                val done = connection.requestWait(timeoutMs.toLong())
                    ?: return null
                if (done !== request) return null
                read = buffer.position()
                raw = ByteArray(read)
                buffer.rewind()
                buffer.get(raw)
            } finally {
                request.close()
            }
        } else {
            raw = ByteArray(REPORT_SIZE + 1)
            read = connection.bulkTransfer(endpoint, raw, raw.size, timeoutMs)
            if (read <= 0) return null
        }
        if (read <= 0) return null
        return when {
            read == REPORT_SIZE + 1 -> raw.copyOfRange(1, REPORT_SIZE + 1)
            read < REPORT_SIZE -> raw.copyOf(read) + ByteArray(REPORT_SIZE - read)
            else -> raw.copyOf(REPORT_SIZE)
        }
    }

    private fun writeCid(report: ByteArray, cid: Long) {
        report[0] = (cid shr 24).toByte()
        report[1] = (cid shr 16).toByte()
        report[2] = (cid shr 8).toByte()
        report[3] = cid.toByte()
    }

    private fun readCid(report: ByteArray): Long =
        ((report[0].toLong() and 0xFF) shl 24) or
            ((report[1].toLong() and 0xFF) shl 16) or
            ((report[2].toLong() and 0xFF) shl 8) or
            (report[3].toLong() and 0xFF)

}
