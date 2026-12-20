package com.usbanywhere.ui.settings

import android.content.ClipData
import android.content.ClipboardManager
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.VpnLock
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.usbanywhere.R
import com.usbanywhere.security.TlsSocketFactoryHelper
import com.usbanywhere.server.SecurePhase
import com.usbanywhere.server.UsbIpServerService
import com.usbanywhere.theme.NeonCyan
import com.usbanywhere.theme.SurfaceDark
import com.usbanywhere.ui.components.tvFocusRing

@Composable
internal fun SecureStatus(paired: Boolean, phase: SecurePhase?) {
    val state = when (phase) {
        SecurePhase.CONNECTING -> R.string.secure_connecting
        SecurePhase.VERIFIED -> R.string.secure_verified
        SecurePhase.ATTACHED -> R.string.client_attached
        SecurePhase.FAILED -> R.string.secure_failed
        else -> if (paired) R.string.secure_paired else R.string.secure_setup
    }
    Text(stringResource(state), color = NeonCyan, fontSize = 14.sp)
}

@Composable
private fun Fingerprint(pin: String) {
    Text(
        pin.chunked(4).joinToString(" "), color = Color.White,
        style = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 15.sp, textDirection = TextDirection.Ltr)
    )
}

@Composable
internal fun SecurePairingCard(viewModel: SettingsViewModel) {
    val store = viewModel.pairing
    val policy by store.state.collectAsStateWithLifecycle()
    val stats by UsbIpServerService.serverStats.collectAsStateWithLifecycle()
    val context = LocalContext.current
    var confirm by remember { mutableStateOf<Int?>(null) }

    LaunchedEffect(policy.secure) {
        if (policy.secure) viewModel.loadIdentity()
    }
    Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = SurfaceDark)) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            if (store.supported || policy.secure) {
                SettingToggleRow(
                    Icons.Default.VpnLock, NeonCyan, stringResource(R.string.secure_only),
                    if (policy.secure) "TLS 1.3 · TCP 3243" else stringResource(R.string.secure_legacy),
                    checked = policy.secure
                ) { if (it) store.mode(true) else confirm = R.string.secure_disable }
            }
            if (!store.supported) {
                Text(stringResource(R.string.secure_unsupported), color = Color.White)
                if (!policy.secure) Text(stringResource(R.string.secure_legacy))
            } else if (policy.secure) {
                val phone = policy.phone
                val pc = policy.pc
                if (policy.failed) Text(stringResource(R.string.secure_failed))
                if (phone != null) {
                    SecureStatus(pc != null, stats.securePhase)
                    Text(stringResource(R.string.secure_phone) + " · SHA-256", color = NeonCyan)
                    Fingerprint(phone)
                    Button(onClick = {
                        context.getSystemService(ClipboardManager::class.java)
                            .setPrimaryClip(ClipData.newPlainText("SHA-256", phone))
                    }, modifier = Modifier.tvFocusRing()) { Text(stringResource(R.string.secure_copy)) }
                    if (pc != null) {
                        Text(stringResource(R.string.secure_pc), color = NeonCyan)
                        Fingerprint(pc)
                        Button(onClick = store::revoke, modifier = Modifier.tvFocusRing()) {
                            Text(stringResource(R.string.secure_revoke))
                        }
                        if (policy.selected != null) {
                            TextButton(onClick = { store.select(pc, null) }, modifier = Modifier.tvFocusRing()) {
                                Text(stringResource(R.string.secure_forget))
                            }
                        }
                    } else {
                        var entry by rememberSaveable(phone) { mutableStateOf("") }
                        val pin = TlsSocketFactoryHelper.normalize(entry)?.takeUnless { it == phone }
                        var verified by remember(pin) { mutableStateOf(false) }
                        OutlinedTextField(
                            value = entry, onValueChange = { if (it.length <= 160) entry = it },
                            label = { Text(stringResource(R.string.secure_pc)) },
                            isError = entry.isNotEmpty() && pin == null,
                            textStyle = TextStyle(fontFamily = FontFamily.Monospace, textDirection = TextDirection.Ltr),
                            modifier = Modifier.fillMaxWidth().tvFocusRing(zoom = 1f)
                        )
                        if (pin != null) {
                            Fingerprint(pin)
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Checkbox(verified, { verified = it }, modifier = Modifier.tvFocusRing())
                                Text(stringResource(R.string.secure_verified_check))
                            }
                            Button(
                                onClick = { store.approve(phone, pin) },
                                enabled = verified, modifier = Modifier.tvFocusRing()
                            ) { Text(stringResource(R.string.secure_approve)) }
                        }
                    }
                }
                if (phone != null || policy.failed) {
                    TextButton(onClick = { confirm = R.string.secure_replace }, modifier = Modifier.tvFocusRing()) {
                        Text(stringResource(R.string.secure_replace))
                    }
                }
            }
        }
    }

    confirm?.let { action ->
        AlertDialog(
            onDismissRequest = { confirm = null },
            title = { Text(stringResource(action)) },
            text = { Text(stringResource(if (action == R.string.secure_disable) R.string.secure_legacy else R.string.secure_setup)) },
            dismissButton = {
                TextButton(onClick = { confirm = null }, modifier = Modifier.tvFocusRing()) {
                    Text(stringResource(R.string.common_cancel))
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    confirm = null
                    if (action == R.string.secure_disable) store.mode(false) else viewModel.loadIdentity(replace = true)
                }, modifier = Modifier.tvFocusRing()) { Text(stringResource(action)) }
            }
        )
    }
}
