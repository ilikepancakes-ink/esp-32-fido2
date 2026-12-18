package ink.ilikepancakes.fidokey.companion.ui

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.provider.Settings
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Bluetooth
import androidx.compose.material.icons.filled.BluetoothDisabled
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Usb
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Snackbar
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import ink.ilikepancakes.fidokey.companion.CompanionViewModel
import ink.ilikepancakes.fidokey.companion.PairingStep
import ink.ilikepancakes.fidokey.companion.UiState
import ink.ilikepancakes.fidokey.companion.model.ConnectionState

enum class Screen { HOME, PASSKEYS, SET_PIN, SETTINGS }

private val BLE_PERMISSIONS = arrayOf(
    Manifest.permission.BLUETOOTH_SCAN,
    Manifest.permission.BLUETOOTH_CONNECT,
)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CompanionApp(activity: FragmentActivity, viewModel: CompanionViewModel) {
    val state by viewModel.uiState.collectAsState()
    var unlocked by remember { mutableStateOf(false) }
    var screen by remember { mutableStateOf(Screen.HOME) }
    val snackbarHostState = remember { SnackbarHostState() }
    val context = LocalContext.current

    var pendingBleAction by remember { mutableStateOf<(() -> Unit)?>(null) }
    val permissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions(),
    ) { grants ->
        val action = pendingBleAction
        pendingBleAction = null
        if (grants.values.all { it }) {
            action?.invoke()
        }
    }
    fun withBlePermissions(action: () -> Unit) {
        val granted = BLE_PERMISSIONS.all {
            ContextCompat.checkSelfPermission(context, it) ==
                PackageManager.PERMISSION_GRANTED
        }
        if (granted) {
            action()
        } else {
            pendingBleAction = action
            permissionLauncher.launch(BLE_PERMISSIONS)
        }
    }

    LaunchedEffect(state.errorMessage, state.infoMessage) {
        val message = (state.errorMessage ?: state.infoMessage)
            ?.takeIf { it.isNotBlank() }
        if (message != null) {
            snackbarHostState.showSnackbar(message)
            // Do not clear here: the inline message card stays visible
            // until the next action, so errors cannot vanish unread.
        }
    }

    Surface(
        modifier = Modifier.fillMaxSize(),
        color = MaterialTheme.colorScheme.background,
    ) {
        if (!unlocked) {
            LockScreen(
                activity = activity,
                onUnlocked = { unlocked = true },
            )
            return@Surface
        }

        BackHandler(enabled = screen == Screen.SET_PIN) { screen = Screen.HOME }

        Scaffold(
            topBar = {
                TopAppBar(title = { Text("FIDO Key Companion") })
            },
            bottomBar = {
                if (state.pairedLocally) {
                    NavigationBar {
                        NavigationBarItem(
                            selected = screen == Screen.HOME || screen == Screen.SET_PIN,
                            onClick = { screen = Screen.HOME },
                            icon = { Icon(Icons.Default.Home, contentDescription = null) },
                            label = { Text("Key") },
                        )
                        NavigationBarItem(
                            selected = screen == Screen.PASSKEYS,
                            onClick = { screen = Screen.PASSKEYS },
                            icon = { Icon(Icons.Default.Key, contentDescription = null) },
                            label = { Text("Passkeys") },
                        )
                        NavigationBarItem(
                            selected = screen == Screen.SETTINGS,
                            onClick = { screen = Screen.SETTINGS },
                            icon = { Icon(Icons.Default.Settings, contentDescription = null) },
                            label = { Text("Settings") },
                        )
                    }
                }
            },
            snackbarHost = {
                SnackbarHost(snackbarHostState) { data ->
                    // Explicit colors: the default snackbar container is
                    // inverseSurface, which under Material You dark
                    // dynamic color rendered as a blank white box with
                    // invisible text on Vel's phone.
                    val isError = state.errorMessage != null
                    Snackbar(
                        containerColor = if (isError) {
                            MaterialTheme.colorScheme.errorContainer
                        } else {
                            MaterialTheme.colorScheme.surfaceContainerHigh
                        },
                        contentColor = if (isError) {
                            MaterialTheme.colorScheme.onErrorContainer
                        } else {
                            MaterialTheme.colorScheme.onSurface
                        },
                    ) {
                        Text(
                            text = data.visuals.message.ifBlank {
                                "Something happened, but no message was provided."
                            },
                            color = if (isError) {
                                MaterialTheme.colorScheme.onErrorContainer
                            } else {
                                MaterialTheme.colorScheme.onSurface
                            },
                        )
                    }
                }
            },
        ) { padding ->
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(padding),
            ) {
                if (state.isBusy) {
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                    Text(
                        text = state.busyMessage ?: "",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
                    )
                }
                val inlineMessage = (state.errorMessage ?: state.infoMessage)
                    ?.takeIf { it.isNotBlank() }
                if (inlineMessage != null) {
                    val isError = state.errorMessage != null
                    Card(
                        colors = CardDefaults.cardColors(
                            containerColor = if (isError) {
                                MaterialTheme.colorScheme.errorContainer
                            } else {
                                MaterialTheme.colorScheme.surfaceContainerHigh
                            },
                            contentColor = if (isError) {
                                MaterialTheme.colorScheme.onErrorContainer
                            } else {
                                MaterialTheme.colorScheme.onSurface
                            },
                        ),
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp, vertical = 8.dp),
                    ) {
                        Text(
                            text = inlineMessage,
                            style = MaterialTheme.typography.bodyMedium,
                            color = if (isError) {
                                MaterialTheme.colorScheme.onErrorContainer
                            } else {
                                MaterialTheme.colorScheme.onSurface
                            },
                            modifier = Modifier.padding(16.dp),
                        )
                    }
                }
                when {
                    !state.pairedLocally -> PairingScreen(
                        state = state,
                        viewModel = viewModel,
                        withBlePermissions = ::withBlePermissions,
                    )
                    screen == Screen.HOME -> HomeScreen(
                        state = state,
                        viewModel = viewModel,
                        withBlePermissions = ::withBlePermissions,
                        onManagePasskeys = { screen = Screen.PASSKEYS },
                        onSetPin = { screen = Screen.SET_PIN },
                    )
                    screen == Screen.PASSKEYS -> PasskeysScreen(
                        activity = activity,
                        state = state,
                        viewModel = viewModel,
                        withBlePermissions = ::withBlePermissions,
                    )
                    screen == Screen.SET_PIN -> SetPinScreen(
                        activity = activity,
                        state = state,
                        viewModel = viewModel,
                        onDone = { screen = Screen.HOME },
                    )
                    screen == Screen.SETTINGS -> SettingsScreen(
                        activity = activity,
                        state = state,
                        viewModel = viewModel,
                        withBlePermissions = ::withBlePermissions,
                    )
                }
            }
        }
    }
}

@Composable
private fun LockScreen(activity: FragmentActivity, onUnlocked: () -> Unit) {
    var error by remember { mutableStateOf<String?>(null) }
    var prompted by remember { mutableStateOf(false) }
    val available = remember { BiometricGate.isAvailable(activity) }

    fun prompt() {
        BiometricGate.authenticate(
            activity = activity,
            title = "Unlock FIDO Key Companion",
            subtitle = "Use your fingerprint, face, or device lock",
            onSuccess = onUnlocked,
            onError = { error = it },
        )
    }

    LaunchedEffect(Unit) {
        if (available && !prompted) {
            prompted = true
            prompt()
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(24.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Icon(
            Icons.Default.Fingerprint,
            contentDescription = null,
            modifier = Modifier.size(64.dp),
            tint = MaterialTheme.colorScheme.primary,
        )
        Spacer(Modifier.height(16.dp))
        Text("FIDO Key Companion", style = MaterialTheme.typography.headlineMedium)
        Spacer(Modifier.height(8.dp))
        Text(
            text = "This app can manage passkeys on your ESP32 FIDO key, " +
                "so it stays locked behind your phone unlock.",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(24.dp))
        if (available) {
            Button(onClick = { prompt() }) {
                Icon(Icons.Default.Fingerprint, contentDescription = null)
                Spacer(Modifier.size(8.dp))
                Text("Unlock")
            }
        } else {
            Text(
                text = "No strong biometric or device lock is set up on this phone. " +
                    "Set a screen lock in Android settings to protect the key controls.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.error,
            )
            Spacer(Modifier.height(16.dp))
            OutlinedButton(onClick = onUnlocked) {
                Text("Continue without a lock")
            }
        }
        error?.let {
            Spacer(Modifier.height(16.dp))
            Text(
                text = it,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.error,
            )
        }
    }
}

@Composable
private fun PairingScreen(
    state: UiState,
    viewModel: CompanionViewModel,
    withBlePermissions: (() -> Unit) -> Unit,
) {
    val context = LocalContext.current
    var pin by remember { mutableStateOf("") }
    val awaitingUsb = state.pairingStep == PairingStep.AWAITING_USB_APPROVAL

    LaunchedEffect(awaitingUsb) {
        if (awaitingUsb) viewModel.refreshUsbPresence()
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
    ) {
        Text("Pair this phone", style = MaterialTheme.typography.headlineSmall)
        Spacer(Modifier.height(8.dp))
        SectionCard {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    Icons.Default.Info,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                )
                Spacer(Modifier.size(8.dp))
                Text(
                    text = "Pairing only links this companion app to the key. " +
                        "It is not WebAuthn and does not create a passkey. " +
                        "Passkeys are still created in your browser or OS, " +
                        "with touch and PIN as usual.",
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
        }
        Spacer(Modifier.height(20.dp))

        StepRow(
            number = 1,
            title = "Open the pairing window",
            body = "The key has no battery. Plug it into USB power first " +
                "(this phone over OTG, a computer, or a power bank), then hold " +
                "the BOOT button until the blue LED blinks rapidly. Bluetooth " +
                "only works while the key is plugged in.",
            done = awaitingUsb,
            active = !awaitingUsb,
        )
        StepRow(
            number = 2,
            title = "Connect over Bluetooth",
            body = "The app exchanges keys with the key over an encrypted, " +
                "bonded Bluetooth link. Accept the Android pairing prompt if one appears.",
            done = awaitingUsb,
            active = !awaitingUsb,
        )
        if (!awaitingUsb) {
            if (!viewModel.isBluetoothEnabled) {
                BluetoothOffCard()
                Spacer(Modifier.height(12.dp))
            }
            Button(
                onClick = { withBlePermissions { viewModel.startPairing() } },
                enabled = !state.isBusy,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Icon(Icons.Default.Bluetooth, contentDescription = null)
                Spacer(Modifier.size(8.dp))
                Text("Connect Bluetooth and pair")
            }
        }

        if (awaitingUsb) {
            StepRow(
                number = 3,
                title = "Enter the key PIN",
                body = when {
                    state.pairingPinRequired ->
                        "A PIN is set on the key. Enter it here; the key checks " +
                            "it during the USB approval step."
                    state.pairingPinUnknown ->
                        "The key did not report whether a PIN is set. Enter the " +
                            "PIN if one is set, or leave this blank."
                    else -> "No PIN is set on the key, so there is nothing to enter."
                },
                done = false,
                active = true,
            )
            if (state.pairingPinRequired || state.pairingPinUnknown) {
                PinField(
                    value = pin,
                    onValueChange = { pin = it },
                    label = if (state.pairingPinRequired) "Key PIN" else "Key PIN (if set)",
                    enabled = !state.isBusy,
                )
                Spacer(Modifier.height(16.dp))
            }

            StepRow(
                number = 4,
                title = "Plug in USB to approve",
                body = "Plug the key into this phone with a USB OTG adapter or cable. " +
                    "Physical possession approves the Bluetooth session from step 2. " +
                    "Touch the key when it blinks. This is not FIDO authentication " +
                    "and creates no passkey.",
                done = false,
                active = true,
            )
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    Icons.Default.Usb,
                    contentDescription = null,
                    tint = if (state.usbDevicePresent) {
                        MaterialTheme.colorScheme.primary
                    } else {
                        MaterialTheme.colorScheme.onSurfaceVariant
                    },
                )
                Spacer(Modifier.size(8.dp))
                Text(
                    text = if (state.usbDevicePresent) {
                        "Key detected on USB."
                    } else {
                        "Key not detected on USB yet."
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.weight(1f),
                )
                OutlinedButton(
                    onClick = { viewModel.refreshUsbPresence() },
                    enabled = !state.isBusy,
                ) {
                    Icon(Icons.Default.Refresh, contentDescription = null)
                    Spacer(Modifier.size(4.dp))
                    Text("Check")
                }
            }
            Spacer(Modifier.height(12.dp))
            Button(
                onClick = { viewModel.approvePairingOverUsb(pin) },
                enabled = !state.isBusy &&
                    (!state.pairingPinRequired || pin.isNotEmpty()),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Icon(Icons.Default.Usb, contentDescription = null)
                Spacer(Modifier.size(8.dp))
                Text("Approve over USB")
            }
            Spacer(Modifier.height(8.dp))
            OutlinedButton(
                onClick = {
                    pin = ""
                    viewModel.cancelPairing()
                },
                enabled = !state.isBusy,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text("Cancel pairing")
            }
        }
    }
}

@Composable
fun BluetoothOffCard() {
    val context = LocalContext.current
    SectionCard {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(
                Icons.Default.BluetoothDisabled,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.error,
            )
            Spacer(Modifier.size(8.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text("Bluetooth is off", style = MaterialTheme.typography.titleMedium)
                Text(
                    text = "Turn Bluetooth on to talk to the key.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            OutlinedButton(
                onClick = {
                    context.startActivity(Intent(Settings.ACTION_BLUETOOTH_SETTINGS))
                },
            ) {
                Text("Settings")
            }
        }
    }
}

@Composable
private fun HomeScreen(
    state: UiState,
    viewModel: CompanionViewModel,
    withBlePermissions: (() -> Unit) -> Unit,
    onManagePasskeys: () -> Unit,
    onSetPin: () -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
    ) {
        SectionCard {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    if (state.isConnected) {
                        Icons.Default.Bluetooth
                    } else {
                        Icons.Default.BluetoothDisabled
                    },
                    contentDescription = null,
                    tint = if (state.isConnected) {
                        MaterialTheme.colorScheme.primary
                    } else {
                        MaterialTheme.colorScheme.onSurfaceVariant
                    },
                    modifier = Modifier.size(32.dp),
                )
                Spacer(Modifier.size(12.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = state.deviceName ?: "esp32-fido-key",
                        style = MaterialTheme.typography.titleMedium,
                    )
                    Text(
                        text = connectionLabel(state.connectionState),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                if (state.isBusy) {
                    CircularProgressIndicator(modifier = Modifier.size(24.dp))
                }
            }
            Spacer(Modifier.height(12.dp))
            if (state.isConnected) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = { viewModel.refreshStatus() },
                        enabled = !state.isBusy,
                        modifier = Modifier.weight(1f),
                    ) {
                        Icon(Icons.Default.Refresh, contentDescription = null)
                        Spacer(Modifier.size(4.dp))
                        Text("Refresh")
                    }
                    OutlinedButton(
                        onClick = { viewModel.disconnect() },
                        enabled = !state.isBusy,
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("Disconnect")
                    }
                }
            } else {
                if (!viewModel.isBluetoothEnabled) {
                    BluetoothOffCard()
                    Spacer(Modifier.height(12.dp))
                }
                Button(
                    onClick = { withBlePermissions { viewModel.connect() } },
                    enabled = !state.isBusy,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Icon(Icons.Default.Bluetooth, contentDescription = null)
                    Spacer(Modifier.size(8.dp))
                    Text("Connect")
                }
            }
        }

        Spacer(Modifier.height(16.dp))

        SectionCard {
            Text("Key status", style = MaterialTheme.typography.titleMedium)
            Spacer(Modifier.height(8.dp))
            val status = state.status
            if (status == null) {
                Text(
                    text = "Connect to read the key status.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            } else {
                StatusRow("PIN", if (status.pinSet) "Set" else "Not set")
                StatusRow("Passkeys stored", status.credentialCount.toString())
                StatusRow(
                    "Bluetooth advertising",
                    if (status.bleAdvertising) "On" else "Off",
                )
                StatusRow("Paired", if (status.paired) "Yes" else "No")
                StatusRow("Firmware", status.firmwareVersionText)
            }
        }

        Spacer(Modifier.height(16.dp))

        // The main action: tell the key to start advertising for
        // passkey use over Bluetooth.
        Button(
            onClick = { viewModel.startBle() },
            enabled = state.isConnected && !state.isBusy,
            modifier = Modifier
                .fillMaxWidth()
                .height(56.dp),
        ) {
            Icon(Icons.Default.Bluetooth, contentDescription = null)
            Spacer(Modifier.size(8.dp))
            Text("Start Bluetooth", style = MaterialTheme.typography.titleMedium)
        }
        Spacer(Modifier.height(8.dp))
        OutlinedButton(
            onClick = { viewModel.stopBle() },
            enabled = state.isConnected && !state.isBusy,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text("Stop Bluetooth")
        }
        if (!state.isConnected) {
            Spacer(Modifier.height(8.dp))
            Text(
                text = "Connect to the key first. Start Bluetooth tells the key to " +
                    "advertise so a computer or phone can use it for passkeys.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }

        if (state.status?.pinSet == false) {
            Spacer(Modifier.height(16.dp))
            SectionCard {
                Text("No PIN set", style = MaterialTheme.typography.titleMedium)
                Spacer(Modifier.height(4.dp))
                Text(
                    text = "Set a PIN to protect passkey management and pairing approval.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.height(12.dp))
                Button(
                    onClick = onSetPin,
                    enabled = state.isConnected && !state.isBusy,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("Set PIN")
                }
            }
        }

        Spacer(Modifier.height(16.dp))
        OutlinedButton(
            onClick = onManagePasskeys,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Icon(Icons.Default.Key, contentDescription = null)
            Spacer(Modifier.size(8.dp))
            Text("Manage passkeys")
        }
    }
}

fun connectionLabel(state: ConnectionState): String = when (state) {
    ConnectionState.DISCONNECTED -> "Disconnected"
    ConnectionState.SCANNING -> "Scanning..."
    ConnectionState.CONNECTING -> "Connecting..."
    ConnectionState.BONDING -> "Bonding. Accept the pairing prompt."
    ConnectionState.AUTHENTICATING -> "Authenticating..."
    ConnectionState.CONNECTED -> "Connected and authenticated"
}
