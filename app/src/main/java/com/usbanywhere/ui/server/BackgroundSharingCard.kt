package com.usbanywhere.ui.server

import android.Manifest
import android.app.NotificationManager
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LifecycleResumeEffect
import com.usbanywhere.R
import com.usbanywhere.data.AppPreferences
import com.usbanywhere.theme.NeonCyan
import com.usbanywhere.theme.SurfaceDark
import com.usbanywhere.ui.components.TvSwitch
import com.usbanywhere.ui.components.tvFocusRing

@Composable
internal fun BackgroundSharingCard() {
    val context = LocalContext.current
    val manager = context.getSystemService(NotificationManager::class.java)
    var enabled by remember { mutableStateOf(AppPreferences.backgroundSharing(context)) }
    var notifications by remember { mutableStateOf(manager.areNotificationsEnabled()) }
    val request = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {
        notifications = manager.areNotificationsEnabled()
    }
    LifecycleResumeEffect(context) {
        notifications = manager.areNotificationsEnabled()
        onPauseOrDispose { }
    }
    fun openSettings(intent: Intent) {
        // Vendors can omit the stock optimization screen. Always offer the app's own settings.
        val info = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:${context.packageName}"))
        runCatching { context.startActivity(intent) }.recoverCatching { context.startActivity(info) }
    }

    Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = SurfaceDark)) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(stringResource(R.string.background_title), modifier = Modifier.weight(1f), color = NeonCyan)
                TvSwitch(checked = enabled, onCheckedChange = { value ->
                    AppPreferences.setBackgroundSharing(context, value)
                    enabled = value
                    if (value && Build.VERSION.SDK_INT >= 33 &&
                        ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) !=
                            PackageManager.PERMISSION_GRANTED
                    ) request.launch(Manifest.permission.POST_NOTIFICATIONS)
                })
            }
            if (enabled) {
                Text(stringResource(R.string.background_help), color = androidx.compose.ui.graphics.Color.White)
                OutlinedButton(
                    onClick = { openSettings(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)) },
                    modifier = Modifier.tvFocusRing()
                ) { Text(stringResource(R.string.background_battery)) }
                OutlinedButton(
                    onClick = {
                        openSettings(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:${context.packageName}")))
                    }, modifier = Modifier.tvFocusRing()
                ) { Text(stringResource(R.string.background_app)) }
                if (!notifications) {
                    Button(
                        onClick = {
                            openSettings(Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                                .putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName))
                        }, modifier = Modifier.tvFocusRing()
                    ) { Text(stringResource(R.string.background_notify)) }
                }
            }
        }
    }
}
