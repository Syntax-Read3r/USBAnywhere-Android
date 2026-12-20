package com.usbanywhere.ui.server

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.usbanywhere.data.ServerRuntimeStats
import com.usbanywhere.data.UsbExportedDevice
import com.usbanywhere.server.UsbHostManager
import com.usbanywhere.server.UsbIpServerService
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

class ServerViewModel(application: Application) : AndroidViewModel(application) {

    val serverStats: StateFlow<ServerRuntimeStats> = UsbIpServerService.serverStats

    internal val pairing = com.usbanywhere.data.AppPreferences.pairing(application)
    private val hostManager: UsbHostManager = UsbHostManager.get(application)

    val connectedDevices: StateFlow<List<UsbExportedDevice>> = hostManager.connectedDevices
    val deviceErrors: StateFlow<Map<String, String>> = hostManager.deviceErrorsFlow
    val lastEnumerationError: StateFlow<String?> = hostManager.lastEnumerationError
    val filteredHubCount: StateFlow<Int> = hostManager.filteredHubCount

    private val _isRefreshing = MutableStateFlow(false)
    val isRefreshing: StateFlow<Boolean> = _isRefreshing.asStateFlow()

    init {
        refreshDevices()
    }

    fun toggleServer() {
        val currentStats = serverStats.value
        if (currentStats.isRunning) {
            UsbIpServerService.stopService(getApplication())
        } else {
            UsbIpServerService.startService(getApplication())
        }
    }

    fun refreshDevices() {
        viewModelScope.launch {
            _isRefreshing.value = true
            hostManager.refreshDevices()
            _isRefreshing.value = false
        }
    }

    fun requestPermission(busId: String) {
        hostManager.requestPermission(busId)
    }

    fun recordVideoPermissionDenied(busId: String, permissionName: String) {
        hostManager.recordVideoPermissionDenied(busId, permissionName)
    }

    fun requiresCameraPermission(busId: String): Boolean {
        return hostManager.requiresCameraPermission(busId)
    }

    fun hasPermission(busId: String): Boolean {
        return hostManager.hasPermission(busId)
    }

    fun toggleShare(device: UsbExportedDevice, secure: Boolean) {
        val policy = pairing.state.value
        if (policy.secure != secure) return
        if (secure) hostManager.select(device, policy.pc ?: return)
        else hostManager.setDeviceShared(device.busId, !device.isShared)
    }
}
