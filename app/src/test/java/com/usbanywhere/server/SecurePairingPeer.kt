package com.usbanywhere.server

import com.usbanywhere.data.UsbExportedDevice
import com.usbanywhere.data.UsbInterfaceInfo
import com.usbanywhere.protocol.UsbIpConstants as Usb
import com.usbanywhere.protocol.UsbIpUrb
import com.usbanywhere.security.ServerIdentity
import com.usbanywhere.security.TlsSocketFactoryHelper
import com.usbanywhere.security.serverCertificate
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Test
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.atomic.AtomicInteger

internal fun keyPair() = KeyPairGenerator.getInstance("EC").apply {
    initialize(ECGenParameterSpec("secp256r1"))
}.generateKeyPair()

internal fun phone() = keyPair().let { ServerIdentity(it.private, serverCertificate(it)) }

internal fun loopback() = ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))

internal class FakeUsb : SecureUsbBackend {
    val device = UsbExportedDevice(
        "1-2", "/sys/bus/usb/devices/1-2", 1, 2, 2, 0x1234, 0x5678,
        deviceClass = 0, deviceSubclass = 0, deviceProtocol = 0,
        interfaces = listOf(UsbInterfaceInfo(0, 3, 0, 0)), isShared = true, hasPermission = true
    )
    @Volatile var devices = listOf(device)
    val inventories = AtomicInteger()
    val opened = AtomicInteger()
    val released = AtomicInteger()

    override fun inventory(): List<UsbExportedDevice> {
        inventories.incrementAndGet()
        return devices
    }

    override fun open(device: UsbExportedDevice): UsbLease {
        opened.incrementAndGet()
        return object : UsbLease {
            override val device = device
            override fun transfer(socket: Socket, input: DataInputStream, output: DataOutputStream, current: () -> Boolean) {
                readUrbCommands(socket, input, current, submit = { cmd, payload, iso ->
                    // Standard control IN GET_CONFIGURATION, independent of the host's expected reply.
                    require(cmd.devId == ((device.busNum shl 16) or device.devNum))
                    require(cmd.direction == Usb.USBIP_DIR_IN && cmd.endpoint == 0)
                    require(cmd.transferBufferLength == 1 && cmd.numberOfPackets == 0)
                    require(payload == null && iso == null)
                    require(cmd.setup.contentEquals(byteArrayOf(0x80.toByte(), 8, 0, 0, 0, 0, 1, 0)))
                    UsbIpUrb.writeRetSubmit(output, cmd.seqNum, 0, cmd.direction, 0,
                        Usb.USBIP_STATUS_OK, 1, 0, 0, 0, null, byteArrayOf(device.configurationValue.toByte()))
                }, unlink = { _, _ -> error("Unexpected unlink") })
            }
            override fun close() { released.incrementAndGet() }
        }
    }
}

/** Only starts an external-facing test when explicitly selected by Start-SecurePairingPeer.ps1. */
class SecurePairingPeer {
    @Test
    fun runPeer() {
        val dir = System.getProperty("securePeerDir")?.let(Path::of) ?: return
        val raw = Files.readString(dir.resolve("client.sha256")).trimEnd('\r', '\n')
        val pc = requireNotNull(TlsSocketFactoryHelper.normalize(raw))
        val identity = phone()
        loopback().use { socket ->
            val usb = FakeUsb()
            val server = SecureUsbServer(socket, identity, pc, { true }, usb)
            runBlocking {
                val job = launch(Dispatchers.IO) { server.serve() }
                try {
                    val temp = Files.createTempFile(dir, "ready-", ".tmp")
                    Files.writeString(temp, """{"port":${socket.localPort},"serverSha256":"${identity.pin}"}""")
                    Files.move(temp, dir.resolve("ready.json"), StandardCopyOption.ATOMIC_MOVE)
                    withTimeout(120_000) {
                        while (!Files.exists(dir.resolve("stop"))) delay(100)
                    }
                    // The bridge must release its lease before listener shutdown can mask a leak.
                    withTimeout(5_000) {
                        while (usb.released.get() == 0) delay(20)
                    }
                    check(usb.opened.get() == 1 && usb.released.get() == 1)
                } finally {
                    server.close()
                    job.join()
                }
            }
        }
    }
}
