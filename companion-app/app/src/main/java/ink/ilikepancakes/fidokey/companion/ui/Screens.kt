package ink.ilikepancakes.fidokey.companion.ui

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
import androidx.compose.material.icons.filled.ArrowBack
import androidx.compose.material.icons.filled.Bluetooth
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.LinkOff
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import ink.ilikepancakes.fidokey.companion.CompanionViewModel
import ink.ilikepancakes.fidokey.companion.UiState
import ink.ilikepancakes.fidokey.companion.model.CredentialInfo

@Composable
fun PasskeysScreen(
    activity: FragmentActivity,
    state: UiState,
    viewModel: CompanionViewModel,
    withBlePermissions: (() -> Unit) -> Unit,
) {
    var pin by remember { mutableStateOf("") }
    var pendingDelete by remember { mutableStateOf<CredentialInfo?>(null) }
    var biometricError by remember { mutableStateOf<String?>(null) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
    ) {
        Text("Manage passkeys", style = MaterialTheme.typography.headlineSmall)
        Spacer(Modifier.height(8.dp))
        Text(
            text = "Resident credentials stored on the key. Deleting one " +
                "removes it from the key for good; the account may still " +
                "list it until you remove it there too.",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(16.dp))

        if (!state.isConnected) {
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
                Text("Connect to the key")
            }
            return@Column
        }

        val credentials = state.credentials
        if (credentials == null) {
            PinField(
                value = pin,
                onValueChange = { pin = it },
                label = "Key PIN",
                enabled = !state.isBusy,
                supportingText = "Needed to list passkeys. Kept in memory " +
                    "only while this screen is unlocked.",
            )
            Spacer(Modifier.height(12.dp))
            Button(
                onClick = { viewModel.loadCredentials(pin) },
                enabled = !state.isBusy && pin.isNotEmpty(),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Icon(Icons.Default.Key, contentDescription = null)
                Spacer(Modifier.size(8.dp))
                Text("List passkeys")
            }
        } else {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text(
                    text = "${credentials.size} passkey(s)",
                    style = MaterialTheme.typography.titleMedium,
                    modifier = Modifier.weight(1f),
                )
                OutlinedButton(
                    onClick = { viewModel.loadCredentials(pin) },
                    enabled = !state.isBusy && pin.isNotEmpty(),
                ) {
                    Icon(Icons.Default.Refresh, contentDescription = null)
                    Spacer(Modifier.size(4.dp))
                    Text("Refresh")
                }
                OutlinedButton(
                    onClick = {
                        pin = ""
                        viewModel.forgetSessionPin()
                    },
                    enabled = !state.isBusy,
                ) {
                    Icon(Icons.Default.Lock, contentDescription = null)
                    Spacer(Modifier.size(4.dp))
                    Text("Lock")
                }
            }
            Spacer(Modifier.height(12.dp))
            if (credentials.isEmpty()) {
                SectionCard {
                    Text(
                        text = "No resident passkeys on this key.",
                        style = MaterialTheme.typography.bodyMedium,
                    )
                }
            }
            credentials.forEach { credential ->
                SectionCard {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            Icons.Default.Key,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                        )
                        Spacer(Modifier.size(12.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = credential.rpId.ifEmpty { "(no RP id)" },
                                style = MaterialTheme.typography.titleMedium,
                            )
                            val name = listOf(credential.displayName, credential.userName)
                                .filter { it.isNotEmpty() }
                                .distinct()
                                .joinToString(" / ")
                            if (name.isNotEmpty()) {
                                Text(
                                    text = name,
                                    style = MaterialTheme.typography.bodyMedium,
                                )
                            }
                            Text(
                                text = "Slot ${credential.slot} · ID ${credential.shortId} · " +
                                    "credProtect ${credential.credProtect}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        IconButton(
                            onClick = {
                                biometricError = null
                                BiometricGate.authenticate(
                                    activity = activity,
                                    title = "Delete passkey",
                                    subtitle = "Confirm it is you before deleting",
                                    onSuccess = { pendingDelete = credential },
                                    onError = { biometricError = it },
                                )
                            },
                            enabled = !state.isBusy,
                        ) {
                            Icon(
                                Icons.Default.Delete,
                                contentDescription = "Delete passkey for ${credential.rpId}",
                                tint = MaterialTheme.colorScheme.error,
                            )
                        }
                    }
                }
                Spacer(Modifier.height(12.dp))
            }
        }

        biometricError?.let {
            Spacer(Modifier.height(8.dp))
            Text(
                text = it,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.error,
            )
        }
    }

    pendingDelete?.let { credential ->
        ConfirmDialog(
            title = "Delete this passkey?",
            body = "The passkey for ${credential.rpId}" +
                (if (credential.userName.isNotEmpty()) " (${credential.userName})" else "") +
                " will be removed from the key. This cannot be undone.",
            confirmLabel = "Delete",
            icon = Icons.Default.Delete,
            onConfirm = {
                pendingDelete = null
                viewModel.deleteCredential(credential)
            },
            onDismiss = { pendingDelete = null },
        )
    }
}

@Composable
fun SetPinScreen(
    activity: FragmentActivity,
    state: UiState,
    viewModel: CompanionViewModel,
    onDone: () -> Unit,
) {
    var pin by remember { mutableStateOf("") }
    var confirmPin by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onDone) {
                Icon(Icons.Default.ArrowBack, contentDescription = "Back")
            }
            Text("Set PIN", style = MaterialTheme.typography.headlineSmall)
        }
        Spacer(Modifier.height(8.dp))

        when {
            state.status == null -> Text(
                text = "Connect to the key first so the app can check whether a PIN is set.",
                style = MaterialTheme.typography.bodyMedium,
            )
            state.status.pinSet -> Text(
                text = "A PIN is already set on this key. Changing it is not " +
                    "supported here; use your operating system security key settings.",
                style = MaterialTheme.typography.bodyMedium,
            )
            else -> {
                Text(
                    text = "Choose a PIN for the key. It protects passkey use, " +
                        "passkey management, and pairing approval. The key will " +
                        "ask for touch to confirm. Write the PIN down somewhere " +
                        "safe; too many wrong tries can lock the key.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.height(16.dp))
                PinField(
                    value = pin,
                    onValueChange = { pin = it },
                    label = "New PIN",
                    enabled = !state.isBusy,
                    supportingText = "4 to 63 characters.",
                )
                Spacer(Modifier.height(12.dp))
                PinField(
                    value = confirmPin,
                    onValueChange = { confirmPin = it },
                    label = "Repeat PIN",
                    enabled = !state.isBusy,
                )
                Spacer(Modifier.height(16.dp))
                Button(
                    onClick = {
                        val validation = pinValidationError(pin)
                        when {
                            validation != null -> error = validation
                            pin != confirmPin -> error = "PINs do not match."
                            else -> {
                                error = null
                                BiometricGate.authenticate(
                                    activity = activity,
                                    title = "Set key PIN",
                                    subtitle = "Confirm it is you",
                                    onSuccess = { viewModel.setPin(pin) },
                                    onError = { error = it },
                                )
                            }
                        }
                    },
                    enabled = state.isConnected && !state.isBusy &&
                        pin.isNotEmpty() && confirmPin.isNotEmpty(),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Icon(Icons.Default.Lock, contentDescription = null)
                    Spacer(Modifier.size(8.dp))
                    Text("Set PIN and touch the key")
                }
                if (!state.isConnected) {
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = "Connect to the key first.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }

        error?.let {
            Spacer(Modifier.height(12.dp))
            Text(
                text = it,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.error,
            )
        }
    }
}

@Composable
fun SettingsScreen(
    activity: FragmentActivity,
    state: UiState,
    viewModel: CompanionViewModel,
    withBlePermissions: (() -> Unit) -> Unit,
) {
    var showUnpair by remember { mutableStateOf(false) }
    var showRemoveLocal by remember { mutableStateOf(false) }
    var unpairPin by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    val pinKnownSet = state.status?.pinSet == true
    val pinKnownUnset = state.status?.pinSet == false

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
    ) {
        Text("Settings", style = MaterialTheme.typography.headlineSmall)
        Spacer(Modifier.height(16.dp))

        SectionCard {
            Text("Key", style = MaterialTheme.typography.titleMedium)
            Spacer(Modifier.height(8.dp))
            StatusRow("Name", state.deviceName ?: "esp32-fido-key")
            StatusRow("Bluetooth address", state.deviceAddress ?: "Unknown")
            StatusRow("Connection", connectionLabel(state.connectionState))
            StatusRow(
                "PIN",
                when {
                    pinKnownSet -> "Set"
                    pinKnownUnset -> "Not set"
                    else -> "Unknown, connect to check"
                },
            )
            StatusRow(
                "Firmware",
                state.status?.firmwareVersionText ?: "Unknown",
            )
            if (!state.isConnected) {
                Spacer(Modifier.height(12.dp))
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
            Text("Unpair", style = MaterialTheme.typography.titleMedium)
            Spacer(Modifier.height(4.dp))
            Text(
                text = "Removes this phone from the key and deletes the stored " +
                    "pairing here. The key asks for touch, and for the PIN if " +
                    "one is set. Passkeys on the key are not deleted.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(12.dp))
            if (!pinKnownUnset) {
                PinField(
                    value = unpairPin,
                    onValueChange = { unpairPin = it },
                    label = if (pinKnownSet) "Key PIN" else "Key PIN (if set)",
                    enabled = !state.isBusy,
                )
                Spacer(Modifier.height(12.dp))
            }
            Button(
                onClick = {
                    error = null
                    BiometricGate.authenticate(
                        activity = activity,
                        title = "Unpair this phone",
                        subtitle = "Confirm it is you",
                        onSuccess = { showUnpair = true },
                        onError = { error = it },
                    )
                },
                enabled = state.isConnected && !state.isBusy &&
                    (!pinKnownSet || unpairPin.isNotEmpty()),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Icon(Icons.Default.LinkOff, contentDescription = null)
                Spacer(Modifier.size(8.dp))
                Text("Unpair")
            }
            if (!state.isConnected) {
                Spacer(Modifier.height(8.dp))
                Text(
                    text = "Connect to the key to unpair it properly.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Spacer(Modifier.height(8.dp))
            TextButton(
                onClick = { showRemoveLocal = true },
                enabled = !state.isBusy,
            ) {
                Text("Remove local pairing only")
            }
        }

        Spacer(Modifier.height(16.dp))

        SectionCard {
            Text("About", style = MaterialTheme.typography.titleMedium)
            Spacer(Modifier.height(4.dp))
            Text(
                text = "Companion app for the ESP32-S3 FIDO2 key. Pairing links " +
                    "this app to the key over Bluetooth plus USB approval; it " +
                    "is not WebAuthn and creates no passkey. The pairing key " +
                    "is stored wrapped by the Android Keystore. No Google " +
                    "services, no accounts, no network access.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(8.dp))
            StatusRow("App version", "0.1.0")
        }

        error?.let {
            Spacer(Modifier.height(12.dp))
            Text(
                text = it,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.error,
            )
        }
    }

    if (showUnpair) {
        ConfirmDialog(
            title = "Unpair this phone?",
            body = "The key will forget this phone and the stored pairing " +
                "here will be deleted. Touch the key when it blinks. " +
                "Passkeys on the key stay.",
            confirmLabel = "Unpair",
            icon = Icons.Default.LinkOff,
            onConfirm = {
                showUnpair = false
                viewModel.unpair(unpairPin)
                unpairPin = ""
            },
            onDismiss = { showUnpair = false },
        )
    }
    if (showRemoveLocal) {
        ConfirmDialog(
            title = "Remove local pairing?",
            body = "This only deletes the pairing stored on this phone. " +
                "The key will still trust this phone until it is unpaired " +
                "or reset, and you will need the full Bluetooth plus USB " +
                "pairing flow to use the app again.",
            confirmLabel = "Remove",
            icon = Icons.Default.Delete,
            onConfirm = {
                showRemoveLocal = false
                viewModel.removeLocalPairing()
            },
            onDismiss = { showRemoveLocal = false },
        )
    }
}
