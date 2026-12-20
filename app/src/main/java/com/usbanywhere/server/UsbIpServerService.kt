package com.usbanywhere.server

import com.usbanywhere.R
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.util.Log
import androidx.core.app.NotificationCompat
import com.usbanywhere.MainActivity
import com.usbanywhere.data.ServerRuntimeStats
import com.usbanywhere.data.AppPreferences
import com.usbanywhere.security.TlsSocketFactoryHelper
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.SupervisorJob
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.NetworkInterface
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicLong

class UsbIpServerService : Service() {

    companion object {
        private const val TAG = "UsbIpServerService"
        private const val CHANNEL_ID = "usbanywhere_server_channel"
        private const val NOTIFICATION_ID = 3240
        private const val DISCOVERY_PORT = 3241
        private val BUSID_REGEX = Regex("^\\d+-[\\d.]+$")

        internal fun isValidBusId(busId: String?): Boolean =
            !busId.isNullOrBlank() && BUSID_REGEX.matches(busId.trim())
        private const val PROBE_MESSAGE = "USBANYWHERE_DISCOVERY_PROBE"
        private const val NSD_SERVICE_TYPE = "_usbanywhere._tcp"

        const val ACTION_START = "com.usbanywhere.server.START"
        const val ACTION_STOP  = "com.usbanywhere.server.STOP"

        private val _serverStats = MutableStateFlow(ServerRuntimeStats())
        val serverStats: StateFlow<ServerRuntimeStats> = _serverStats.asStateFlow()

        val hostManagerInstance: UsbHostManager?
            get() = hostManager

        @Volatile private var hostManager: UsbHostManager? = null

        @Volatile private var current: UsbIpServerService? = null
        internal fun stopForPolicyChange() {
            current?.let {
                it.stopServer()
                it.stopSelf()
            }
        }

        internal fun closeSessions() {
            current?.secureServer?.disconnectAll()
        }

        internal fun disconnect(bus: String) {
            current?.secureServer?.disconnect(bus)
            current?.sessionRegistry?.disconnect(bus)
        }

        fun startService(context: Context) {
            val intent = Intent(context, UsbIpServerService::class.java).apply {
                action = ACTION_START
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stopService(context: Context) {
            val intent = Intent(context, UsbIpServerService::class.java).apply {
                action = ACTION_STOP
            }
            context.startService(intent)
        }
    }

    private val pairing by lazy { AppPreferences.pairing(this) }
    @Volatile private var generation = 0L
    @Volatile private var secureServer: SecureUsbServer? = null
    private val controlClients = ConcurrentHashMap.newKeySet<Socket>()
    private var serverSocket: ServerSocket? = null
    private var acceptJob: Job? = null
    private var statsJob: Job? = null
    private var udpResponderJob: Job? = null
    private var udpResponderSocket: DatagramSocket? = null
    private var tcpControlJob: Job? = null
    private var tcpControlSocket: ServerSocket? = null

    private var nsdManager: NsdManager? = null
    private var registrationListener: NsdManager.RegistrationListener? = null

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var wakeLock: PowerManager.WakeLock? = null
    private var background: BackgroundSharing? = null
    private var lastNotification: String? = null
    private var wifiLock: WifiManager.WifiLock? = null

    private val activeWorkers = CopyOnWriteArrayList<UsbIpServerWorker>()
    private val sessionRegistry = ActiveBusSessionRegistry()
    private val totalPackets = AtomicLong(0)
    private val totalBytes = AtomicLong(0)
    private var lastPacketCount = 0L
    private var lastStatsTimestamp = System.currentTimeMillis()

    override fun attachBaseContext(newBase: Context) {
        super.attachBaseContext(com.usbanywhere.data.AppLanguage.wrap(newBase))
    }

    override fun onCreate() {
        super.onCreate()
        current = this
        createNotificationChannel()
        hostManager = UsbHostManager.get(applicationContext)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopServer()
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_START, null -> {
                if (acceptJob != null) return START_STICKY
                startForegroundNotification()
                acquireLocks()
                startServer()
            }
        }
        return START_STICKY
    }

    override fun onDestroy() {
        if (current === this) current = null
        stopServer(_serverStats.value.lastError)
        serviceScope.cancel()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.notif_channel_name),
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = getString(R.string.notif_channel_description)
            }
            val manager = getSystemService(NotificationManager::class.java)
            manager.createNotificationChannel(channel)
        }
    }

    private fun statusText(phase: SecurePhase?): String {
        if (phase == null) return getString(R.string.notif_server_active_text, AppPreferences.getServerPort(this))
        val label = when (phase) {
            SecurePhase.CONNECTING -> R.string.secure_connecting
            SecurePhase.VERIFIED -> R.string.secure_verified
            SecurePhase.ATTACHED -> R.string.client_attached
            SecurePhase.PAIRED -> R.string.secure_paired
            SecurePhase.FAILED -> R.string.secure_failed
        }
        return getString(R.string.secure_only) + " · " + getString(label)
    }

    private fun notification(text: String): Notification {
        val launchIntent = Intent(this, MainActivity::class.java)
        val pendingIntent = PendingIntent.getActivity(
            this,
            0,
            launchIntent,
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) PendingIntent.FLAG_IMMUTABLE else 0
        )

        val stop = PendingIntent.getService(
            this, 1, Intent(this, UsbIpServerService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle(getString(R.string.notif_server_active_title))
            .setContentText(text)
            .setOnlyAlertOnce(true)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .addAction(android.R.drawable.ic_media_pause, getString(R.string.background_stop), stop)
            .setSmallIcon(android.R.drawable.stat_sys_upload)
            .setContentIntent(pendingIntent)
            .setOngoing(true)
            .build()
    }

    private fun startForegroundNotification() {
        val text = if (pairing.state.value.secure) getString(R.string.secure_only) + " · TLS 1.3" else statusText(null)
        val notification = notification(text)
        lastNotification = text

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    @android.annotation.SuppressLint("MissingPermission")
    @Synchronized
    private fun maintainSharing(run: Long) {
        if (generation != run || !_serverStats.value.isRunning) return
        updateCpuLock()
        val text = statusText(_serverStats.value.securePhase)
        if (text == lastNotification) return
        val manager = getSystemService(NotificationManager::class.java)
        // Notification permission is optional. Denial must never terminate a USB session.
        if (manager.areNotificationsEnabled()) {
            runCatching { manager.notify(NOTIFICATION_ID, notification(text)) }
                .onSuccess { lastNotification = text }
                .onFailure { Log.w(TAG, "Cannot refresh server notification") }
        }
    }

    private fun updateCpuLock() {
        val lock = wakeLock ?: return
        val timeout = background?.nextTimeout(
            SystemClock.elapsedRealtime(), pairing.state.value.secure,
            AppPreferences.backgroundSharing(this), lock.isHeld
        ) ?: return
        runCatching {
            if (timeout > 0) lock.acquire(timeout) else if (lock.isHeld) lock.release()
        }.onFailure { Log.w(TAG, "Could not update server wake lock") }
    }

    private fun acquireLocks() {
        try {
            val powerManager = getSystemService(Context.POWER_SERVICE) as PowerManager
            wakeLock = powerManager.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "USBAnywhere::ServerWakeLock").apply {
                setReferenceCounted(false)
            }
            background = BackgroundSharing(SystemClock.elapsedRealtime())
            updateCpuLock()
        } catch (_: Exception) {
            Log.w(TAG, "Cannot acquire server wake lock")
        }

        try {
            val wifiManager = applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
            wifiLock = wifiManager.createWifiLock(WifiManager.WIFI_MODE_FULL_HIGH_PERF, "USBAnywhere::ServerWifiLock").apply {
                acquire()
            }
        } catch (e: Exception) {
            Log.w(TAG, "Failed to acquire locks: ${e.message}")
        }
    }

    private fun releaseLocks() {
        background = null
        lastNotification = null
        runCatching { wakeLock?.let { if (it.isHeld) it.release() } }
            .onFailure { Log.w(TAG, "Could not release wake lock") }
        wakeLock = null
        runCatching { wifiLock?.let { if (it.isHeld) it.release() } }
            .onFailure { Log.w(TAG, "Could not release Wi-Fi lock") }
        wifiLock = null
    }

    private fun configurePeer(socket: Socket) {
        // Secure pairing requires API 29+, where fromSocket duplicates the descriptor.
        if (Build.VERSION.SDK_INT < 29 || !AppPreferences.backgroundSharing(this) || !NativeUsbfsBridge.isAvailable) return
        val configured = runCatching {
            ParcelFileDescriptor.fromSocket(socket)?.use { NativeUsbfsBridge.nativeSetKeepAlive(it.fd) } == true
        }.getOrDefault(false)
        if (!configured) Log.w(TAG, "Using system TCP keepalive settings")
    }

    private fun watchWifi(server: SecureUsbServer) {
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onLost(network: Network) {
                // A sleeping peer may never send FIN. Release the claim before a fresh IMPORT.
                server.disconnectAll()
            }
        }
        val request = NetworkRequest.Builder().addTransportType(NetworkCapabilities.TRANSPORT_WIFI).build()
        getSystemService(ConnectivityManager::class.java).registerNetworkCallback(request, callback)
        networkCallback = callback
    }

    private fun resolveBindInetAddress(): java.net.InetAddress? {
        val raw = AppPreferences.getBindAddress(applicationContext).trim()
        if (raw.isEmpty() || raw == "0.0.0.0") return null
        return try {
            java.net.InetAddress.getByName(raw)
        } catch (_: Exception) {
            null
        }
    }

    private fun openBoundServerSocket(port: Int, bindAddr: java.net.InetAddress?): ServerSocket {
        if (bindAddr == null) return ServerSocket(port)
        return try {
            ServerSocket(port, 50, bindAddr)
        } catch (e: Exception) {
            Log.w(TAG, "Bind to ${bindAddr.hostAddress}:$port failed (${e.message}), falling back to 0.0.0.0:$port")
            ServerSocket(port)
        }
    }

    private fun packet(packets: Long, bytes: Long) {
        totalPackets.addAndGet(packets)
        totalBytes.addAndGet(bytes)
    }

    @Synchronized
    private fun startServer() {
        val run = ++generation
        val secure = pairing.state.value.secure
        acceptJob = serviceScope.launch {
            try {
                if (secure) startSecure(run) else startLegacy(run)
            } catch (e: Exception) {
                if (run == generation && isActive) {
                    Log.e(TAG, "Listener stopped (${e.javaClass.simpleName})")
                    serviceScope.launch(Dispatchers.Main) {
                        if (run == generation) {
                            stopServer(getString(if (secure) R.string.secure_failed else R.string.server_status_stopped))
                            stopSelf()
                        }
                    }
                }
            }
        }
    }

    private suspend fun startSecure(run: Long) {
        val identity = checkNotNull(pairing.identity())
        val pc = checkNotNull(pairing.state.value.pc)
        check(pairing.state.value.trusts(identity.pin, pc))
        // The generation changes before any peer trust mutation. Keep the per-URB check cheap.
        val trusted = { run == generation && pairing.state.value.pc == pc }
        check(trusted())
        val bind = AppPreferences.secureBindAddress(this).takeUnless { it.isEmpty() || it == "0.0.0.0" }
            ?.let { java.net.InetAddress.getByName(it) }
        // A configured interface must never widen to a wildcard on bind failure.
        var attempt = 0
        val listener = ServerSocket()
        try {
            listener.reuseAddress = true
            while (trusted()) {
                try {
                    listener.bind(java.net.InetSocketAddress(bind, TlsSocketFactoryHelper.TLS_PORT), 8)
                    break
                } catch (e: java.net.BindException) {
                    if (attempt >= 3) throw e
                    delay(500L shl attempt++)
                }
            }
            check(trusted() && listener.isBound)
            val backend = AndroidUsbBackend(UsbHostManager.get(applicationContext), pc, trusted, ::packet)
            val server = SecureUsbServer(listener, identity, pc, trusted, backend, ::configurePeer) { phase, clients ->
                _serverStats.update { stats ->
                    if (trusted()) stats.copy(securePhase = phase, activeClientsCount = clients) else stats
                }
            }
            synchronized(this) {
                check(trusted())
                secureServer = server
                watchWifi(server)
                listening(run, bind?.hostAddress, TlsSocketFactoryHelper.TLS_PORT, SecurePhase.PAIRED)
            }
            server.serve()
            check(!trusted())
        } finally {
            listener.close()
        }
    }

    private fun listening(run: Long, address: String?, port: Int, phase: SecurePhase? = null) {
        _serverStats.value = ServerRuntimeStats(
            isRunning = true, listeningIp = address ?: getLocalIpAddress(), listeningPort = port, securePhase = phase
        )
        startStatsMonitor(run, address)
    }

    private fun startLegacy(run: Long) {
        UsbHostManager.get(applicationContext).refreshDevices()
        val port = AppPreferences.getServerPort(applicationContext)
        val bindAddr = resolveBindInetAddress()
        openBoundServerSocket(port, bindAddr).use { socket ->
            synchronized(this) {
                if (run != generation || pairing.state.value.secure) return
                serverSocket = socket
                registerNsdService(port)
                startUdpResponder(run)
                startTcpControlResponder(run)
                listening(run, bindAddr?.hostAddress, port)
            }
            while (run == generation) {
                val client = socket.accept()
                synchronized(this) {
                    if (run != generation) {
                        client.close()
                        return
                    }
                    val worker = UsbIpServerWorker(
                        client, UsbHostManager.get(applicationContext), ::packet,
                        {
                            activeWorkers.remove(it)
                            if (generation == run) updateClientCount()
                        },
                        sessionRegistry
                    )
                    activeWorkers.add(worker)
                    updateClientCount()
                    serviceScope.launch { worker.run() }
                }
            }
        }
    }

    private fun registerNsdService(port: Int) {
        try {
            nsdManager = getSystemService(Context.NSD_SERVICE) as? NsdManager
            val rawName = "USBAnywhere-${Build.MODEL.replace(" ", "-")}"
            val serviceInfo = NsdServiceInfo().apply {
                serviceName = rawName
                serviceType = NSD_SERVICE_TYPE
                setPort(port)
            }

            registrationListener = object : NsdManager.RegistrationListener {
                override fun onServiceRegistered(registeredInfo: NsdServiceInfo) {
                    Log.i(TAG, "mDNS Service registered: ${registeredInfo.serviceName}")
                }

                override fun onRegistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {
                    Log.w(TAG, "mDNS Service registration failed: $errorCode")
                }

                override fun onServiceUnregistered(arg0: NsdServiceInfo) {
                    Log.i(TAG, "mDNS Service unregistered successfully")
                }

                override fun onUnregistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {
                    Log.w(TAG, "mDNS Service unregistration failed: $errorCode")
                }
            }

            nsdManager?.registerService(serviceInfo, NsdManager.PROTOCOL_DNS_SD, registrationListener)
        } catch (e: Exception) {
            Log.w(TAG, "Exception during mDNS registration: ${e.message}")
        }
    }

    private fun unregisterNsdService() {
        try {
            registrationListener?.let { nsdManager?.unregisterService(it) }
        } catch (e: Exception) {
            Log.w(TAG, "Exception during mDNS unregistration: ${e.message}")
        }
        registrationListener = null
    }

    private fun startUdpResponder(run: Long) {
        udpResponderJob?.cancel()
        udpResponderJob = serviceScope.launch {
            try {
                val socket = DatagramSocket(DISCOVERY_PORT)
                synchronized(this@UsbIpServerService) {
                    if (run != generation) {
                        socket.close()
                        return@launch
                    }
                    udpResponderSocket = socket
                }
                val buffer = ByteArray(1024)
                val packet = DatagramPacket(buffer, buffer.size)
                val serverName = "USBANYWHERE_SERVER:${Build.MODEL}"
                val responseBytes = serverName.toByteArray()

                while (isActive && !socket.isClosed) {
                    try {
                        socket.receive(packet)
                        val receivedStr = String(packet.data, 0, packet.length).trim()
                        if (run == generation && receivedStr == PROBE_MESSAGE) {
                            val replyPacket = DatagramPacket(
                                responseBytes,
                                responseBytes.size,
                                packet.address,
                                packet.port
                            )
                            socket.send(replyPacket)
                            Log.d(TAG, "Replied to UDP discovery probe from ${packet.address}")
                        }
                    } catch (e: Exception) {
                        if (!isActive || socket.isClosed) break
                    }
                }
            } catch (e: Exception) {
                Log.w(TAG, "UDP Responder socket could not bind: ${e.message}")
            }
        }
    }

    private fun stopUdpResponder() {
        udpResponderJob?.cancel()
        try {
            udpResponderSocket?.close()
        } catch (_: Exception) {}
        udpResponderSocket = null
        tcpControlJob?.cancel()
        try {
            tcpControlSocket?.close()
        } catch (_: Exception) {}
        tcpControlSocket = null
    }

    /** Mutating control commands are limited to loopback, link-local, RFC1918 and CGNAT (Tailscale/ZeroTier) peers. */
    private fun isTrustedControlPeer(addr: java.net.InetAddress?): Boolean {
        if (addr == null) return false
        if (addr.isLoopbackAddress || addr.isSiteLocalAddress || addr.isLinkLocalAddress) return true
        val b = addr.address
        return b.size == 4 && (b[0].toInt() and 0xFF) == 100 && (b[1].toInt() and 0xC0) == 0x40
    }

    private fun startTcpControlResponder(run: Long) {
        tcpControlJob?.cancel()
        tcpControlJob = serviceScope.launch {
            try {
                val ctrlSocket = openBoundServerSocket(DISCOVERY_PORT, resolveBindInetAddress())
                synchronized(this@UsbIpServerService) {
                    if (run != generation) {
                        ctrlSocket.close()
                        return@launch
                    }
                    tcpControlSocket = ctrlSocket
                }
                while (isActive && !ctrlSocket.isClosed) {
                    val client = try { ctrlSocket.accept() } catch (_: Exception) { break }
                    controlClients.add(client)
                    if (run != generation) client.close()
                    launch control@{
                        try {
                            client.soTimeout = 2500
                            val line = client.getInputStream().bufferedReader(Charsets.UTF_8).readLine()?.trim() ?: ""
                            if (generation != run || pairing.state.value.secure) return@control
                            val parts = line.split(" ", limit = 2)
                            val cmd = parts.firstOrNull()?.uppercase() ?: ""
                            val arg = parts.getOrNull(1)?.trim() ?: ""
                            val hm = UsbHostManager.get(applicationContext)
                            val mutating = cmd == "BIND" || cmd == "UNBIND" || cmd == "PAIR"
                            val response = if (mutating && !isTrustedControlPeer(client.inetAddress)) {
                                Log.w(TAG, "Rejected $cmd from untrusted peer ${client.inetAddress}")
                                org.json.JSONObject().put("status", "ERROR").put("message", "Forbidden").toString()
                            } else when (cmd) {
                                "PAIR" -> {
                                    val vr = com.usbanywhere.security.PairingCodeManager.verifyCode(arg)
                                    if (!vr.success) {
                                        org.json.JSONObject().put("status", "DENIED").put("message", vr.message).toString()
                                    } else {
                                        val hostName = android.os.Build.MODEL ?: "Android"
                                        org.json.JSONObject()
                                            .put("status", "OK")
                                            .put("server", hostName)
                                            .put("server_name", hostName)
                                            .put("token", vr.controlToken)
                                            .put("control_token", vr.controlToken)
                                            .put("tls_port", 0)
                                            .put("tls_fingerprint", "")
                                            .toString()
                                    }
                                }
                                "LIST" -> {
                                    val arr = org.json.JSONArray()
                                    val devices = hm.connectedDevices.value
                                    for (d in devices) {
                                        val obj = org.json.JSONObject()
                                        obj.put("busid", d.busId)
                                        obj.put("vid", d.vendorHex.lowercase())
                                        obj.put("pid", d.productHex.lowercase())
                                        obj.put("description", d.friendlyName)
                                        obj.put("shared", d.isShared)
                                        obj.put("attached", d.isAttached)
                                        // Optional descriptor strings; older clients ignore extra keys.
                                        DescriptorNameExport.manufacturer(d).takeIf { it.isNotEmpty() }?.let { obj.put("manufacturer", it) }
                                        DescriptorNameExport.product(d).takeIf { it.isNotEmpty() }?.let { obj.put("product", it) }
                                        arr.put(obj)
                                    }
                                    val reply = org.json.JSONObject().put("devices", arr)
                                    val names = DescriptorNameExport.collect(devices)
                                    if (names.isNotEmpty()) {
                                        val map = org.json.JSONObject()
                                        for ((busId, pair) in names) {
                                            val entry = org.json.JSONObject()
                                            if (pair.first.isNotEmpty()) entry.put("manufacturer", pair.first)
                                            if (pair.second.isNotEmpty()) entry.put("product", pair.second)
                                            map.put(busId, entry)
                                        }
                                        reply.put("descriptor_names", map)
                                    }
                                    reply.toString()
                                }
                                "BIND" -> {
                                    if (!isValidBusId(arg)) {
                                        org.json.JSONObject().put("status", "ERROR").put("busid", arg).put("message", "Invalid BusId").toString()
                                    } else {
                                        hm.setDeviceShared(arg, true)
                                        org.json.JSONObject().put("status", "OK").put("busid", arg).toString()
                                    }
                                }
                                "UNBIND" -> {
                                    if (!isValidBusId(arg)) {
                                        org.json.JSONObject().put("status", "ERROR").put("busid", arg).put("message", "Invalid BusId").toString()
                                    } else {
                                        hm.setDeviceShared(arg, false)
                                        org.json.JSONObject().put("status", "OK").put("busid", arg).toString()
                                    }
                                }
                                "STATUS" -> {
                                    val versionName = try {
                                        @Suppress("DEPRECATION")
                                        packageManager.getPackageInfo(packageName, 0).versionName ?: "3.5.0"
                                    } catch (_: Exception) {
                                        "3.5.0"
                                    }
                                    org.json.JSONObject()
                                        .put("status", "OK")
                                        .put("version", versionName)
                                        .put("platform", "android")
                                        .toString()
                                }
                                else -> org.json.JSONObject().put("status", "ERROR").put("message", "Unknown command").toString()
                            }
                            val out = client.getOutputStream()
                            out.write((response + "\n").toByteArray(Charsets.UTF_8))
                            out.flush()
                        } catch (_: Exception) {
                        } finally {
                            controlClients.remove(client)
                            client.close()
                        }
                    }
                }
            } catch (e: Exception) {
                Log.w(TAG, "TCP 3241 control socket could not bind: ${e.message}")
            }
        }
    }

    private fun startStatsMonitor(run: Long, address: String?) {
        statsJob?.cancel()
        statsJob = serviceScope.launch {
            while (isActive) {
                delay(1000)
                val now = System.currentTimeMillis()
                val currentPackets = totalPackets.get()
                val deltaPackets = currentPackets - lastPacketCount
                val deltaSec = (now - lastStatsTimestamp) / 1000.0
                val hz = if (deltaSec > 0) deltaPackets / deltaSec else 0.0

                lastPacketCount = currentPackets
                lastStatsTimestamp = now

                _serverStats.update { stats ->
                    if (run != generation) stats else stats.copy(
                        listeningIp = address ?: getLocalIpAddress(),
                        totalPacketsSent = currentPackets,
                        totalBytesSent = totalBytes.get(),
                        currentPollingRateHz = hz
                    )
                }
                maintainSharing(run)
            }
        }
    }

    private fun updateClientCount() {
        _serverStats.update { if (it.securePhase == null) it.copy(activeClientsCount = activeWorkers.size) else it }
    }

    private fun removeForegroundNotification() {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                stopForeground(STOP_FOREGROUND_REMOVE)
            } else {
                @Suppress("DEPRECATION")
                stopForeground(true)
            }
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
            nm?.cancel(NOTIFICATION_ID)
        } catch (_: Exception) {}
    }

    @Synchronized
    private fun stopServer(error: String? = null) {
        // Invalidate late accepts before closing listeners, including handshakes and idle controls.
        ++generation
        networkCallback?.let {
            runCatching { getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(it) }
                .onFailure { Log.w(TAG, "Could not unregister Wi-Fi callback") }
        }
        networkCallback = null
        secureServer?.close()
        secureServer = null
        controlClients.forEach { it.close() }
        controlClients.clear()
        unregisterNsdService()
        stopUdpResponder()
        tcpControlJob = null
        acceptJob?.cancel()
        acceptJob = null
        statsJob?.cancel()
        for (w in activeWorkers) {
            w.close()
        }
        activeWorkers.clear()
        sessionRegistry.clearAll()
        try {
            serverSocket?.close()
        } catch (_: Exception) {}
        serverSocket = null
        releaseLocks()
        removeForegroundNotification()

        _serverStats.value = ServerRuntimeStats(
            isRunning = false,
            lastError = error,
            listeningIp = "0.0.0.0",
            activeClientsCount = 0
        )
        Log.i(TAG, "USBAnywhere USB/IP Server stopped")
    }

    private fun getLocalIpAddress(): String {
        try {
            val interfaces = NetworkInterface.getNetworkInterfaces()
            for (intf in interfaces) {
                val addrs = intf.inetAddresses
                for (addr in addrs) {
                    if (!addr.isLoopbackAddress && addr is Inet4Address) {
                        return addr.hostAddress ?: "0.0.0.0"
                    }
                }
            }
        } catch (_: Exception) {}
        return "0.0.0.0"
    }
}
