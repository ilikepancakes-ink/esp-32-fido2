package ink.ilikepancakes.fidokey.companion

import android.app.Application
import android.util.Log
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import ink.ilikepancakes.fidokey.companion.ble.BleManager
import ink.ilikepancakes.fidokey.companion.ble.CompanionClient
import ink.ilikepancakes.fidokey.companion.ble.PairBeginResult
import ink.ilikepancakes.fidokey.companion.data.SecureStore
import ink.ilikepancakes.fidokey.companion.model.ConnectionState
import ink.ilikepancakes.fidokey.companion.model.CredentialInfo
import ink.ilikepancakes.fidokey.companion.model.DeviceException
import ink.ilikepancakes.fidokey.companion.model.DeviceStatus
import ink.ilikepancakes.fidokey.companion.model.DeviceStatusInfo
import ink.ilikepancakes.fidokey.companion.usb.UsbPairing
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/** Pairing steps shown to the user, in order. */
enum class PairingStep {
    /** 1. Hold BOOT until rapid blue blink. 2. Connect Bluetooth (PAIR_BEGIN). */
    READY_TO_CONNECT,

    /** 3. Enter PIN if one is set. 4. Plug in USB to approve. */
    AWAITING_USB_APPROVAL,
}

data class UiState(
    val pairedLocally: Boolean = false,
    val connectionState: ConnectionState = ConnectionState.DISCONNECTED,
    val deviceName: String? = null,
    val deviceAddress: String? = null,
    val status: DeviceStatusInfo? = null,
    val credentials: List<CredentialInfo>? = null,
    val busyMessage: String? = null,
    val errorMessage: String? = null,
    val infoMessage: String? = null,
    val pairingStep: PairingStep = PairingStep.READY_TO_CONNECT,
    val pairingPinRequired: Boolean = false,
    val pairingPinUnknown: Boolean = false,
    val usbDevicePresent: Boolean = false,
) {
    val isBusy: Boolean get() = busyMessage != null
    val isConnected: Boolean get() = connectionState == ConnectionState.CONNECTED
}

class CompanionViewModel(application: Application) : AndroidViewModel(application) {

    private companion object {
        const val TAG = "CompanionViewModel"
    }

    private val store = SecureStore(application)
    private val ble = BleManager(application)
    private val client = CompanionClient(ble, viewModelScope)

    private val _uiState = MutableStateFlow(
        UiState(
            pairedLocally = store.isPaired,
            deviceName = store.deviceName,
            deviceAddress = store.deviceAddress,
        ),
    )
    val uiState: StateFlow<UiState> = _uiState.asStateFlow()

    // Tentative pairing material. Held in memory only, never persisted
    // until USB approval succeeds.
    private var pairBegin: PairBeginResult? = null

    // PIN kept in memory only while managing passkeys, so delete does
    // not need a second PIN prompt. Cleared on disconnect and on demand.
    private var sessionPin: String? = null

    init {
        viewModelScope.launch {
            ble.connectionState.collect { state ->
                _uiState.update { it.copy(connectionState = state) }
                if (state == ConnectionState.DISCONNECTED) {
                    sessionPin = null
                    _uiState.update { it.copy(credentials = null) }
                }
            }
        }
        viewModelScope.launch {
            ble.statusValues.collect { value ->
                val parsed = ink.ilikepancakes.fidokey.companion.ble.Protocol
                    .parseStatusCharacteristic(value)
                if (parsed != null && client.isAuthenticated) {
                    // Flags-only status (1 byte) has no credential count
                    // or firmware version; merge it into the full status
                    // instead of overwriting those fields with zeroes.
                    _uiState.update { state ->
                        val old = state.status
                        state.copy(
                            status = if (value.size == 1 && old != null) {
                                old.copy(
                                    pinSet = parsed.pinSet,
                                    bleAdvertising = parsed.bleAdvertising,
                                    paired = parsed.paired,
                                )
                            } else {
                                parsed
                            },
                        )
                    }
                }
            }
        }
    }

    val isBluetoothEnabled: Boolean get() = ble.isBluetoothEnabled

    fun clearMessages() {
        _uiState.update { it.copy(errorMessage = null, infoMessage = null) }
    }

    fun refreshUsbPresence() {
        val present = UsbPairing.findDevice(getApplication()) != null
        _uiState.update { it.copy(usbDevicePresent = present) }
    }

    // -- pairing -----------------------------------------------------------

    /**
     * Steps 1 and 2: user holds BOOT for the pairing window, then this
     * connects over BLE and runs PAIR_BEGIN.
     */
    fun startPairing() {
        runBusy("Connecting over Bluetooth...") {
            try {
            ble.connect(preferredAddress = null)
            _uiState.update {
                it.copy(deviceName = ble.deviceName, deviceAddress = ble.deviceAddress)
            }
            val result = client.pairBegin()
            pairBegin = result
            refreshUsbPresence()
            _uiState.update {
                it.copy(
                    pairingStep = PairingStep.AWAITING_USB_APPROVAL,
                    pairingPinRequired = result.pinSetHint == true,
                    pairingPinUnknown = result.pinSetHint == null,
                    infoMessage = "Bluetooth step done. Now approve over USB.",
                )
            }
            } catch (e: Exception) {
                pairBegin = null
                ble.disconnect()
                throw e
            }
        }
    }

    /**
     * Steps 3 and 4: PIN (when set) plus physical USB plug in. [pin] may
     * be empty when no PIN is set. On success the auth key is stored and
     * a BLE session is authenticated to prove the whole flow worked.
     */
    fun approvePairingOverUsb(pin: String) {
        val begin = pairBegin
        if (begin == null) {
            _uiState.update {
                it.copy(errorMessage = "Start pairing over Bluetooth first.")
            }
            return
        }
        runBusy("Waiting for USB approval. Touch the key when it blinks...") {
            val context = getApplication<Application>()
            val device = UsbPairing.findDevice(context)
                ?: throw IllegalStateException(
                    "Key not seen on USB. Plug it into the phone with a USB OTG " +
                        "adapter or cable, then tap approve again.",
                )
            if (!UsbPairing.requestPermission(context, device)) {
                throw IllegalStateException(
                    "USB permission was denied. Tap approve and allow access to the key.",
                )
            }
            UsbPairing.approvePairing(
                context = context,
                device = device,
                sessionId = begin.sessionId,
                authKey = begin.tentativeAuthKey,
                pin = pin.ifEmpty { null },
            )
            // Device stored the pairing. Persist our side now.
            store.saveAuthKey(begin.tentativeAuthKey)
            store.deviceAddress = ble.deviceAddress
            store.deviceName = ble.deviceName
            pairBegin = null
            _uiState.update {
                it.copy(
                    pairedLocally = true,
                    pairingStep = PairingStep.READY_TO_CONNECT,
                    pairingPinRequired = false,
                    pairingPinUnknown = false,
                    infoMessage = "Paired. This did not create a passkey.",
                )
            }
            // Prove it end to end over BLE. If BLE dropped while the key
            // was on USB, reconnect once.
            try {
                if (ble.connectionState.value == ConnectionState.DISCONNECTED) {
                    ble.connect(store.deviceAddress)
                }
                client.authenticate(begin.tentativeAuthKey)
                refreshStatusInternal()
            } catch (e: Exception) {
                ble.disconnect()
                _uiState.update {
                    it.copy(
                        infoMessage = "Paired and stored. Bluetooth check failed " +
                            "(${e.message}). Unplug USB and tap Connect.",
                    )
                }
            }
        }
    }

    fun cancelPairing() {
        pairBegin = null
        ble.disconnect()
        _uiState.update {
            it.copy(
                pairingStep = PairingStep.READY_TO_CONNECT,
                pairingPinRequired = false,
                pairingPinUnknown = false,
            )
        }
    }

    // -- normal connection ---------------------------------------------------

    fun connect() {
        val authKey = store.loadAuthKey()
        if (authKey == null) {
            _uiState.update {
                it.copy(
                    pairedLocally = false,
                    errorMessage = "No pairing stored on this phone. Pair over Bluetooth and USB first.",
                )
            }
            return
        }
        runBusy("Connecting...") {
            ble.connect(store.deviceAddress)
            store.deviceAddress = ble.deviceAddress
            store.deviceName = ble.deviceName
            _uiState.update {
                it.copy(deviceName = ble.deviceName, deviceAddress = ble.deviceAddress)
            }
            try {
                client.authenticate(authKey)
            } catch (e: DeviceException) {
                ble.disconnect()
                if (e.status == DeviceStatus.AUTH_FAILED ||
                    e.status == DeviceStatus.NOT_PAIRED
                ) {
                    throw IllegalStateException(
                        "The key does not recognize this phone's pairing. " +
                            "Unpair on the key or remove the local pairing in Settings, then pair again.",
                    )
                }
                throw e
            } catch (e: Exception) {
                ble.disconnect()
                throw e
            }
            refreshStatusInternal()
        }
    }

    fun disconnect() {
        client.resetSession()
        ble.disconnect()
        sessionPin = null
        _uiState.update { it.copy(status = null, credentials = null) }
    }

    fun refreshStatus() {
        runBusy("Reading status...") { refreshStatusInternal() }
    }

    private suspend fun refreshStatusInternal() {
        val status = client.status()
        _uiState.update { it.copy(status = status) }
    }

    fun startBle() {
        runBusy("Starting Bluetooth on the key...") {
            client.startBle()
            refreshStatusInternal()
            _uiState.update { it.copy(infoMessage = "Bluetooth started on the key.") }
        }
    }

    fun stopBle() {
        runBusy("Stopping Bluetooth on the key...") {
            client.stopBle()
            refreshStatusInternal()
            _uiState.update { it.copy(infoMessage = "Bluetooth stopped on the key.") }
        }
    }

    // -- PIN and credentials ---------------------------------------------------

    fun setPin(pin: String) {
        runBusy("Setting PIN. Touch the key when it blinks...") {
            client.setPin(pin)
            refreshStatusInternal()
            _uiState.update { it.copy(infoMessage = "PIN set.") }
        }
    }

    fun loadCredentials(pin: String) {
        runBusy("Loading passkeys...") {
            val credentials = client.listCredentials(pin)
            sessionPin = pin
            _uiState.update { it.copy(credentials = credentials) }
        }
    }

    fun deleteCredential(credential: CredentialInfo) {
        val pin = sessionPin
        if (pin == null) {
            _uiState.update {
                it.copy(errorMessage = "Enter the PIN again to manage passkeys.")
            }
            return
        }
        runBusy("Deleting passkey...") {
            client.deleteCredential(pin, credential.credentialId)
            val credentials = client.listCredentials(pin)
            _uiState.update {
                it.copy(
                    credentials = credentials,
                    infoMessage = "Passkey deleted.",
                )
            }
            refreshStatusInternal()
        }
    }

    fun forgetSessionPin() {
        sessionPin = null
        _uiState.update { it.copy(credentials = null) }
    }

    // -- unpair ----------------------------------------------------------------

    fun unpair(pin: String) {
        runBusy("Unpairing. Touch the key when it blinks...") {
            client.unpair(pin)
            store.clear()
            sessionPin = null
            ble.disconnect()
            _uiState.update {
                it.copy(
                    pairedLocally = false,
                    status = null,
                    credentials = null,
                    deviceAddress = null,
                    infoMessage = "Unpaired. The key no longer trusts this phone.",
                )
            }
        }
    }

    /** Removes only the local copy, for when the key is unreachable. */
    fun removeLocalPairing() {
        store.clear()
        client.resetSession()
        ble.disconnect()
        sessionPin = null
        pairBegin = null
        _uiState.update {
            it.copy(
                pairedLocally = false,
                status = null,
                credentials = null,
                deviceAddress = null,
                pairingStep = PairingStep.READY_TO_CONNECT,
                infoMessage = "Local pairing removed. The key may still list this phone " +
                    "until it is unpaired or reset.",
            )
        }
    }

    // -- helpers -----------------------------------------------------------------

    private fun runBusy(message: String, block: suspend () -> Unit) {
        if (_uiState.value.isBusy) return
        _uiState.update { it.copy(busyMessage = message, errorMessage = null, infoMessage = null) }
        viewModelScope.launch {
            try {
                block()
            } catch (e: DeviceException) {
                Log.e(TAG, "Device error during: $message", e)
                _uiState.update {
                    it.copy(errorMessage = e.status.message.ifBlank {
                        "The key returned an error during: $message"
                    })
                }
            } catch (e: Exception) {
                Log.e(TAG, "Failed during: $message", e)
                val detail = e.message?.takeIf { it.isNotBlank() }
                    ?: e.javaClass.simpleName
                _uiState.update {
                    it.copy(errorMessage = "Failed: $message $detail")
                }
            } finally {
                _uiState.update { it.copy(busyMessage = null) }
            }
        }
    }
}
