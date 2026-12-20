package com.usbanywhere.server

import com.usbanywhere.data.UsbExportedDevice
import com.usbanywhere.protocol.UsbIpConstants as Usb
import com.usbanywhere.protocol.UsbIpPackets
import com.usbanywhere.security.ServerIdentity
import com.usbanywhere.security.TlsSocketFactoryHelper as Tls
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import java.io.Closeable
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.ServerSocket
import java.net.Socket
import java.security.cert.X509Certificate
import java.util.concurrent.ConcurrentHashMap
import javax.net.ssl.SSLSocket

enum class SecurePhase { PAIRED, CONNECTING, VERIFIED, ATTACHED, FAILED }

internal interface UsbLease : Closeable {
    val device: UsbExportedDevice
    fun transfer(socket: Socket, input: DataInputStream, output: DataOutputStream, current: () -> Boolean)
}

internal interface SecureUsbBackend {
    /** A fresh local inventory. Sharing must be scoped to this peer and this physical attachment. */
    fun inventory(): List<UsbExportedDevice>
    fun open(device: UsbExportedDevice): UsbLease?
}

/** Owns all raw sockets, even during handshake. Closing raw TCP interrupts blocking TLS reads. */
internal class SecureUsbServer(
    private val listener: ServerSocket,
    private val identity: ServerIdentity,
    private val pc: String,
    private val trusted: () -> Boolean,
    private val backend: SecureUsbBackend,
    private val onAuthorizedSocket: (Socket) -> Unit = {},
    private val status: (SecurePhase, Int) -> Unit = { _, _ -> }
) : Closeable {
    private val slots = Semaphore(8)
    private val connections = ConcurrentHashMap<Socket, SecurePhase>()
    private val attached = ConcurrentHashMap<String, Socket>()

    init {
        Tls.context(identity, pc) // Detect unavailable TLS before advertising readiness.
    }

    @Synchronized
    private fun report(failed: Boolean = false) {
        if (listener.isClosed) return
        val phases = connections.values.toTypedArray()
        val phase = when {
            SecurePhase.ATTACHED in phases -> SecurePhase.ATTACHED
            SecurePhase.VERIFIED in phases -> SecurePhase.VERIFIED
            SecurePhase.CONNECTING in phases -> SecurePhase.CONNECTING
            failed -> SecurePhase.FAILED
            else -> SecurePhase.PAIRED
        }
        status(phase, phases.count { it == SecurePhase.VERIFIED || it == SecurePhase.ATTACHED })
    }

    suspend fun serve() = coroutineScope {
        try {
            while (isActive && !listener.isClosed && trusted()) {
                val raw = try {
                    listener.accept()
                } catch (e: java.io.IOException) {
                    if (listener.isClosed) break else throw e
                }
                if (!slots.tryAcquire()) {
                    raw.close()
                    continue
                }
                connections[raw] = SecurePhase.CONNECTING
                if (listener.isClosed || !trusted()) raw.close()
                report()
                val job = launch(Dispatchers.IO) {
                    var failed = false
                    try {
                        raw.tcpNoDelay = true
                        raw.keepAlive = true
                        val deadline = launch(start = kotlinx.coroutines.CoroutineStart.UNDISPATCHED) {
                            delay(12_000)
                            if (connections[raw] != SecurePhase.ATTACHED) raw.close()
                        }
                        try {
                            authenticateAndServe(raw)
                        } finally {
                            deadline.cancel()
                        }
                    } catch (e: CancellationException) {
                        throw e
                    } catch (_: Exception) {
                        // Do not expose peer data, protocol payloads or provider errors in logs.
                        failed = true
                    } finally {
                        connections.remove(raw)
                        report(failed)
                    }
                }
                job.invokeOnCompletion {
                    connections.remove(raw)
                    slots.release()
                    raw.close()
                }
            }
        } finally {
            close()
        }
    }

    private suspend fun authenticateAndServe(raw: Socket) {
        Tls.authenticate(raw, identity, pc).use { tls ->
            check(trusted() && !raw.isClosed)
            connections[raw] = SecurePhase.VERIFIED
            report()
            handle(raw, tls)
        }
    }

    private fun allowed(): List<UsbExportedDevice> {
        check(trusted() && !listener.isClosed)
        return backend.inventory().filter { it.isShared && it.hasPermission }
    }

    private suspend fun handle(raw: Socket, tls: SSLSocket) {
        val input = DataInputStream(tls.inputStream.buffered())
        val output = DataOutputStream(tls.outputStream.buffered())
        require(input.readUnsignedShort() == Usb.USBIP_VERSION)
        val op = input.readShort()
        require(input.readInt() == 0)
        when (op) {
            Usb.OP_REQ_DEVLIST -> UsbIpPackets.writeRepDevlist(output, allowed())
            Usb.OP_REQ_IMPORT -> {
                val bus = UsbIpPackets.readFixedString(input, Usb.SYSFS_BUSID_SIZE)
                val device = allowed().singleOrNull { it.busId == bus }
                // Deny duplicates until cleanup completes. Never invoke the legacy takeover path.
                if (device == null || !trusted() || attached.putIfAbsent(bus, raw) != null) {
                    UsbIpPackets.writeRepImport(output, Usb.USBIP_STATUS_ERROR, null)
                    return
                }
                try {
                    val leaf = tls.session.peerCertificates.single() as X509Certificate
                    fun current() = trusted() && !raw.isClosed && !listener.isClosed
                    fun stillAllowed(): Boolean {
                        if (!current()) return false
                        identity.certificate.checkValidity()
                        leaf.checkValidity()
                        return allowed().any { it.busId == bus && it.attachmentId == device.attachmentId }
                    }
                    val lease = if (stillAllowed() && current()) backend.open(device) else null
                    if (lease == null) {
                        UsbIpPackets.writeRepImport(output, Usb.USBIP_STATUS_ERROR, null)
                        return
                    }
                    lease.use {
                        check(stillAllowed())
                        onAuthorizedSocket(raw)
                        check(current())
                        UsbIpPackets.writeRepImport(output, Usb.USBIP_STATUS_OK, it.device)
                        tls.soTimeout = 0 // A touched key can legitimately be idle for hours.
                        connections[raw] = SecurePhase.ATTACHED
                        report()
                        coroutineScope {
                            // Permission can disappear without an Android broadcast.
                            val monitor = launch(Dispatchers.IO) {
                                while (isActive) {
                                    delay(750)
                                    if (!runCatching { stillAllowed() }.getOrDefault(false)) {
                                        raw.close()
                                        break
                                    }
                                }
                            }
                            try {
                                it.transfer(tls, input, output, ::current)
                            } finally {
                                monitor.cancel()
                            }
                        }
                    }
                } finally {
                    attached.remove(bus, raw)
                }
            }
            else -> throw IllegalArgumentException("Unsupported operation")
        }
        // A DEVLIST socket is never promoted to an IMPORT socket.
    }

    fun disconnect(bus: String) {
        attached[bus]?.close()
    }

    fun disconnectAll() {
        connections.keys.forEach { it.close() }
    }

    override fun close() {
        try {
            listener.close()
        } finally {
            disconnectAll()
        }
    }
}
