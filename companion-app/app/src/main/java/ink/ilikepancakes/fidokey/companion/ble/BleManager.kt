package ink.ilikepancakes.fidokey.companion.ble

import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import android.os.ParcelUuid
import ink.ilikepancakes.fidokey.companion.model.ConnectionState
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull

/**
 * BLE transport only: scan, bond, connect, MTU, notifications, writes.
 * Protocol framing lives in [CompanionClient]. Callers must hold
 * BLUETOOTH_SCAN and BLUETOOTH_CONNECT before calling [connect].
 *
 * The link must be encrypted and bonded. If the device is not bonded
 * yet, [connect] calls createBond() and waits for the system pairing
 * flow before discovering services.
 */
@SuppressLint("MissingPermission")
class BleManager(private val context: Context) {

    private val bluetoothManager =
        context.getSystemService(Context.BLUETOOTH_SERVICE) as BluetoothManager
    private val adapter: BluetoothAdapter?
        get() = bluetoothManager.adapter

    val isBluetoothEnabled: Boolean
        get() = adapter?.isEnabled == true

    private val _connectionState = MutableStateFlow(ConnectionState.DISCONNECTED)
    val connectionState: StateFlow<ConnectionState> = _connectionState

    private val _responses = MutableSharedFlow<ByteArray>(extraBufferCapacity = 64)
    val responses: SharedFlow<ByteArray> = _responses

    private val _statusValues = MutableSharedFlow<ByteArray>(extraBufferCapacity = 16)
    val statusValues: SharedFlow<ByteArray> = _statusValues

    var deviceAddress: String? = null
        private set
    var deviceName: String? = null
        private set
    var negotiatedMtu: Int = DEFAULT_MTU
        private set

    private var gatt: BluetoothGatt? = null
    private var commandCharacteristic: BluetoothGattCharacteristic? = null
    private var statusCharacteristic: BluetoothGattCharacteristic? = null

    private var connectDeferred: CompletableDeferred<Unit>? = null
    private var servicesDeferred: CompletableDeferred<Unit>? = null
    private var mtuDeferred: CompletableDeferred<Int>? = null
    private var descriptorDeferred: CompletableDeferred<Unit>? = null
    private var writeDeferred: CompletableDeferred<Unit>? = null
    private var readDeferred: CompletableDeferred<ByteArray>? = null
    private var bondDeferred: CompletableDeferred<Unit>? = null
    private var bondReceiver: BroadcastReceiver? = null

    private val gattCallback = object : BluetoothGattCallback() {
        override fun onConnectionStateChange(gatt: BluetoothGatt, status: Int, newState: Int) {
            when (newState) {
                BluetoothProfile.STATE_CONNECTED -> {
                    if (status == BluetoothGatt.GATT_SUCCESS) {
                        connectDeferred?.complete(Unit)
                    } else {
                        connectDeferred?.completeExceptionally(
                            IllegalStateException("BLE connect failed (status $status)."),
                        )
                    }
                }
                BluetoothProfile.STATE_DISCONNECTED -> {
                    val wasConnecting = connectDeferred?.isActive == true
                    _connectionState.value = ConnectionState.DISCONNECTED
                    if (wasConnecting) {
                        connectDeferred?.completeExceptionally(
                            IllegalStateException("BLE connection dropped (status $status)."),
                        )
                    }
                    failPending(IllegalStateException("Bluetooth disconnected."))
                }
            }
        }

        override fun onMtuChanged(gatt: BluetoothGatt, mtu: Int, status: Int) {
            if (status == BluetoothGatt.GATT_SUCCESS) negotiatedMtu = mtu
            mtuDeferred?.complete(negotiatedMtu)
        }

        override fun onServicesDiscovered(gatt: BluetoothGatt, status: Int) {
            if (status == BluetoothGatt.GATT_SUCCESS) {
                servicesDeferred?.complete(Unit)
            } else {
                servicesDeferred?.completeExceptionally(
                    IllegalStateException("Service discovery failed (status $status)."),
                )
            }
        }

        override fun onDescriptorWrite(
            gatt: BluetoothGatt,
            descriptor: BluetoothGattDescriptor,
            status: Int,
        ) {
            if (status == BluetoothGatt.GATT_SUCCESS) {
                descriptorDeferred?.complete(Unit)
            } else {
                descriptorDeferred?.completeExceptionally(
                    IllegalStateException("Enabling notifications failed (status $status)."),
                )
            }
        }

        override fun onCharacteristicWrite(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            status: Int,
        ) {
            if (status == BluetoothGatt.GATT_SUCCESS) {
                writeDeferred?.complete(Unit)
            } else {
                writeDeferred?.completeExceptionally(
                    IllegalStateException("BLE write failed (status $status)."),
                )
            }
        }

        @Deprecated("Used on API 31 and 32")
        override fun onCharacteristicChanged(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
        ) {
            @Suppress("DEPRECATION")
            handleNotification(characteristic, characteristic.value ?: return)
        }

        override fun onCharacteristicChanged(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            value: ByteArray,
        ) {
            handleNotification(characteristic, value)
        }

        @Deprecated("Used on API 31 and 32")
        override fun onCharacteristicRead(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            status: Int,
        ) {
            @Suppress("DEPRECATION")
            handleRead(status, characteristic.value)
        }

        override fun onCharacteristicRead(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            value: ByteArray,
            status: Int,
        ) {
            handleRead(status, value)
        }
    }

    private fun handleNotification(
        characteristic: BluetoothGattCharacteristic,
        value: ByteArray,
    ) {
        when (characteristic.uuid) {
            Protocol.RESPONSE_UUID -> _responses.tryEmit(value.copyOf())
            Protocol.STATUS_UUID -> _statusValues.tryEmit(value.copyOf())
        }
    }

    private fun handleRead(status: Int, value: ByteArray?) {
        if (status == BluetoothGatt.GATT_SUCCESS && value != null) {
            readDeferred?.complete(value.copyOf())
        } else {
            readDeferred?.completeExceptionally(
                IllegalStateException("BLE read failed (status $status)."),
            )
        }
    }

    private fun failPending(error: Throwable) {
        listOf(
            servicesDeferred, descriptorDeferred, writeDeferred,
        ).forEach { it?.completeExceptionally(error) }
        readDeferred?.completeExceptionally(error)
        mtuDeferred?.complete(negotiatedMtu)
    }

    /**
     * Scans for the key (or connects directly to [preferredAddress] when
     * known), bonds if needed, discovers the companion service and
     * enables response and status notifications.
     */
    suspend fun connect(preferredAddress: String?) {
        disconnect()
        val bluetoothAdapter = adapter
            ?: throw IllegalStateException("This phone has no Bluetooth adapter.")
        if (!bluetoothAdapter.isEnabled) {
            throw IllegalStateException("Bluetooth is off. Turn it on and try again.")
        }

        val device: BluetoothDevice = if (preferredAddress != null) {
            try {
                _connectionState.value = ConnectionState.CONNECTING
                connectToDevice(bluetoothAdapter.getRemoteDevice(preferredAddress))
                bluetoothAdapter.getRemoteDevice(preferredAddress)
            } catch (e: Exception) {
                // Direct connect failed (key may use a rotating address or
                // be out of range). Fall back to scanning.
                disconnect()
                scanForDevice(bluetoothAdapter).also { found ->
                    _connectionState.value = ConnectionState.CONNECTING
                    connectToDevice(found)
                }
            }
        } else {
            scanForDevice(bluetoothAdapter).also { found ->
                _connectionState.value = ConnectionState.CONNECTING
                connectToDevice(found)
            }
        }

        deviceAddress = device.address
        deviceName = device.name ?: Protocol.DEVICE_NAME
        try {
            ensureBonded(device)
            requestLargeMtu()
            discoverAndSubscribe()
        } catch (e: Exception) {
            disconnect()
            throw e
        }
    }

    private suspend fun scanForDevice(bluetoothAdapter: BluetoothAdapter): BluetoothDevice {
        _connectionState.value = ConnectionState.SCANNING
        val scanner = bluetoothAdapter.bluetoothLeScanner
            ?: throw IllegalStateException("BLE scanning is not available. Is Bluetooth on?")
        val found = CompletableDeferred<BluetoothDevice>()
        val callback = object : ScanCallback() {
            override fun onScanResult(callbackType: Int, result: ScanResult) {
                if (!found.isCompleted) found.complete(result.device)
            }

            override fun onScanFailed(errorCode: Int) {
                if (!found.isCompleted) {
                    found.completeExceptionally(
                        IllegalStateException("BLE scan failed (error $errorCode)."),
                    )
                }
            }
        }
        val filters = listOf(
            ScanFilter.Builder()
                .setServiceUuid(ParcelUuid(Protocol.SERVICE_UUID))
                .build(),
            ScanFilter.Builder()
                .setDeviceName(Protocol.DEVICE_NAME)
                .build(),
        )
        val settings = ScanSettings.Builder()
            .setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY)
            .build()
        scanner.startScan(filters, settings, callback)
        try {
            return withTimeout(SCAN_TIMEOUT_MS) { found.await() }
        } catch (e: TimeoutCancellationException) {
            throw IllegalStateException(
                "Key not found over Bluetooth. The key has no battery: plug " +
                    "it into USB power first (phone OTG, computer, or power " +
                    "bank), keep it nearby, and hold BOOT until the blue LED " +
                    "blinks rapidly if pairing.",
            )
        } finally {
            try {
                scanner.stopScan(callback)
            } catch (e: Exception) {
                // Adapter may have been turned off mid scan.
            }
        }
    }

    private suspend fun connectToDevice(device: BluetoothDevice) {
        val deferred = CompletableDeferred<Unit>()
        connectDeferred = deferred
        val newGatt = device.connectGatt(context, false, gattCallback, BluetoothDevice.TRANSPORT_LE)
            ?: throw IllegalStateException("Could not start BLE connection.")
        gatt = newGatt
        try {
            withTimeout(CONNECT_TIMEOUT_MS) { deferred.await() }
        } catch (e: TimeoutCancellationException) {
            throw IllegalStateException("Timed out connecting to the key over Bluetooth.")
        }
    }

    private suspend fun ensureBonded(device: BluetoothDevice) {
        if (device.bondState == BluetoothDevice.BOND_BONDED) return
        _connectionState.value = ConnectionState.BONDING
        val deferred = CompletableDeferred<Unit>()
        bondDeferred = deferred
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(ctx: Context, intent: Intent) {
                if (intent.action != BluetoothDevice.ACTION_BOND_STATE_CHANGED) return
                val changed = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    intent.getParcelableExtra(
                        BluetoothDevice.EXTRA_DEVICE,
                        BluetoothDevice::class.java,
                    )
                } else {
                    @Suppress("DEPRECATION")
                    intent.getParcelableExtra(BluetoothDevice.EXTRA_DEVICE)
                }
                if (changed?.address != device.address) return
                when (intent.getIntExtra(BluetoothDevice.EXTRA_BOND_STATE, -1)) {
                    // Verify against the device itself so a spoofed
                    // broadcast cannot fake a bonded link.
                    BluetoothDevice.BOND_BONDED ->
                        if (device.bondState == BluetoothDevice.BOND_BONDED) {
                            deferred.complete(Unit)
                        }
                    BluetoothDevice.BOND_NONE -> deferred.completeExceptionally(
                        IllegalStateException(
                            "Bluetooth bonding was rejected or failed. " +
                                "Forget the key in Android Bluetooth settings and try again.",
                        ),
                    )
                }
            }
        }
        bondReceiver = receiver
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            context.registerReceiver(
                receiver,
                IntentFilter(BluetoothDevice.ACTION_BOND_STATE_CHANGED),
                Context.RECEIVER_EXPORTED,
            )
        } else {
            @Suppress("UnspecifiedRegisterReceiverFlag")
            context.registerReceiver(
                receiver,
                IntentFilter(BluetoothDevice.ACTION_BOND_STATE_CHANGED),
            )
        }
        try {
            if (!device.createBond()) {
                throw IllegalStateException("Could not start Bluetooth bonding.")
            }
            withTimeout(BOND_TIMEOUT_MS) { deferred.await() }
        } catch (e: TimeoutCancellationException) {
            throw IllegalStateException(
                "Timed out bonding. Accept the pairing prompt on the phone and try again.",
            )
        } finally {
            unregisterBondReceiver()
            bondDeferred = null
        }
    }

    private fun unregisterBondReceiver() {
        bondReceiver?.let {
            try {
                context.unregisterReceiver(it)
            } catch (e: IllegalArgumentException) {
                // Already unregistered.
            }
        }
        bondReceiver = null
    }

    private suspend fun requestLargeMtu() {
        val currentGatt = gatt ?: return
        val deferred = CompletableDeferred<Int>()
        mtuDeferred = deferred
        // Frames are small, but LIST_CREDS fragments and the PAIR_BEGIN
        // response are happier with a large MTU. Firmware should allow
        // at least 247; anything above 100 works for this protocol.
        if (currentGatt.requestMtu(517)) {
            withTimeoutOrNull(3_000) { deferred.await() }
        }
        mtuDeferred = null
    }

    private suspend fun discoverAndSubscribe() {
        val currentGatt = gatt ?: throw IllegalStateException("Not connected.")
        val deferred = CompletableDeferred<Unit>()
        servicesDeferred = deferred
        if (!currentGatt.discoverServices()) {
            throw IllegalStateException("Could not start service discovery.")
        }
        try {
            withTimeout(10_000) { deferred.await() }
        } catch (e: TimeoutCancellationException) {
            throw IllegalStateException("Timed out discovering Bluetooth services.")
        } finally {
            servicesDeferred = null
        }

        val service = currentGatt.getService(Protocol.SERVICE_UUID)
            ?: throw IllegalStateException(
                "Companion service not found on this device. Is it the ESP32 FIDO key " +
                    "running companion firmware?",
            )
        commandCharacteristic = service.getCharacteristic(Protocol.COMMAND_UUID)
            ?: throw IllegalStateException("Companion command characteristic not found.")
        val responseCharacteristic = service.getCharacteristic(Protocol.RESPONSE_UUID)
            ?: throw IllegalStateException("Companion response characteristic not found.")
        statusCharacteristic = service.getCharacteristic(Protocol.STATUS_UUID)

        enableNotifications(responseCharacteristic)
        statusCharacteristic?.let { enableNotifications(it) }
        _connectionState.value = ConnectionState.CONNECTED
    }

    private suspend fun enableNotifications(characteristic: BluetoothGattCharacteristic) {
        val currentGatt = gatt ?: throw IllegalStateException("Not connected.")
        if (!currentGatt.setCharacteristicNotification(characteristic, true)) {
            throw IllegalStateException("Could not enable Bluetooth notifications.")
        }
        val descriptor = characteristic.getDescriptor(Protocol.CCCD_UUID) ?: return
        val deferred = CompletableDeferred<Unit>()
        descriptorDeferred = deferred
        val started = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            currentGatt.writeDescriptor(
                descriptor,
                BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE,
            ) == BluetoothGatt.GATT_SUCCESS
        } else {
            @Suppress("DEPRECATION")
            descriptor.value = BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
            @Suppress("DEPRECATION")
            currentGatt.writeDescriptor(descriptor)
        }
        if (!started) {
            descriptorDeferred = null
            throw IllegalStateException("Could not enable Bluetooth notifications.")
        }
        try {
            withTimeout(5_000) { deferred.await() }
        } catch (e: TimeoutCancellationException) {
            throw IllegalStateException("Timed out enabling Bluetooth notifications.")
        } finally {
            descriptorDeferred = null
        }
    }

    /** Writes one whole frame to the command characteristic. */
    suspend fun writeFrame(frame: ByteArray) {
        val currentGatt = gatt ?: throw IllegalStateException("Not connected to the key.")
        val characteristic = commandCharacteristic
            ?: throw IllegalStateException("Not connected to the key.")
        val deferred = CompletableDeferred<Unit>()
        writeDeferred = deferred
        // A single writeCharacteristic call is used on purpose: Android
        // performs a long (prepare/execute) write when the frame exceeds
        // the MTU. The protocol has no length field, so manual chunking
        // would corrupt framing.
        val started = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            currentGatt.writeCharacteristic(
                characteristic,
                frame,
                BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT,
            ) == BluetoothGatt.GATT_SUCCESS
        } else {
            @Suppress("DEPRECATION")
            characteristic.value = frame
            characteristic.writeType = BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
            @Suppress("DEPRECATION")
            currentGatt.writeCharacteristic(characteristic)
        }
        if (!started) {
            writeDeferred = null
            throw IllegalStateException("BLE write could not start.")
        }
        try {
            withTimeout(10_000) { deferred.await() }
        } catch (e: TimeoutCancellationException) {
            throw IllegalStateException("Timed out writing to the key over Bluetooth.")
        } finally {
            writeDeferred = null
        }
    }

    /** Reads the status characteristic, or null when it is absent. */
    suspend fun readStatusCharacteristic(): ByteArray? {
        val currentGatt = gatt ?: return null
        val characteristic = statusCharacteristic ?: return null
        val deferred = CompletableDeferred<ByteArray>()
        readDeferred = deferred
        if (!currentGatt.readCharacteristic(characteristic)) {
            readDeferred = null
            return null
        }
        return try {
            withTimeoutOrNull(5_000) { deferred.await() }
        } catch (e: Exception) {
            null
        } finally {
            readDeferred = null
        }
    }

    fun markConnected() {
        _connectionState.value = ConnectionState.CONNECTED
    }

    fun markAuthenticating() {
        _connectionState.value = ConnectionState.AUTHENTICATING
    }

    fun disconnect() {
        unregisterBondReceiver()
        try {
            gatt?.disconnect()
        } catch (e: Exception) {
            // Already gone.
        }
        try {
            gatt?.close()
        } catch (e: Exception) {
            // Already gone.
        }
        gatt = null
        commandCharacteristic = null
        statusCharacteristic = null
        negotiatedMtu = DEFAULT_MTU
        if (_connectionState.value != ConnectionState.DISCONNECTED) {
            _connectionState.value = ConnectionState.DISCONNECTED
        }
    }

    private companion object {
        const val DEFAULT_MTU = 23
        const val SCAN_TIMEOUT_MS = 15_000L
        const val CONNECT_TIMEOUT_MS = 15_000L
        const val BOND_TIMEOUT_MS = 60_000L
    }
}
