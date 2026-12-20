package com.usbanywhere.server

import com.usbanywhere.client.LegacySockets
import com.usbanywhere.protocol.UsbIpConstants as Usb
import com.usbanywhere.protocol.UsbIpPackets
import com.usbanywhere.security.Pairing
import com.usbanywhere.security.ServerIdentity
import com.usbanywhere.security.TlsSocketFactoryHelper as Tls
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import com.usbanywhere.security.issueLeaf
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.junit.Assert.*
import org.junit.Test
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.KeyStore
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.Date
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509TrustManager

private fun pc(expired: Boolean = false): ServerIdentity {
    val pair = keyPair()
    val now = System.currentTimeMillis()
    val leaf = issueLeaf(pair, "CN=Test PC", KeyPurposeId.id_kp_clientAuth,
        Date(now - 120_000), Date(now + if (expired) -60_000 else 3600_000))
    return ServerIdentity(pair.private, leaf)
}

private fun clientContext(id: ServerIdentity?, pin: String): SSLContext {
    val keys = id?.let {
        val store = KeyStore.getInstance("PKCS12").apply {
            load(null)
            setKeyEntry("pc", id.key, charArrayOf(), arrayOf(id.certificate))
        }
        KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
            init(store, charArrayOf())
        }.keyManagers
    }
    val trust = object : X509TrustManager {
        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        override fun checkClientTrusted(chain: Array<out X509Certificate>, authType: String) =
            throw CertificateException()
        override fun checkServerTrusted(chain: Array<out X509Certificate>, authType: String) =
            Tls.verify(chain.single(), pin, Tls.SERVER_AUTH)
    }
    return SSLContext.getInstance("TLS").apply { init(keys, arrayOf(trust), null) }
}

private val devlist = byteArrayOf(1, 17, -128, 5, 0, 0, 0, 0)

private fun Socket.list(): List<String> {
    getOutputStream().write(devlist)
    val input = DataInputStream(getInputStream())
    assertEquals(0x01110005, input.readInt())
    assertEquals(0, input.readInt())
    return UsbIpPackets.readRepDevlist(input).map { it.busId }
}

private fun Socket.attach(bus: String, success: Boolean = true) {
    val out = DataOutputStream(getOutputStream())
    out.writeInt(0x01118003)
    out.writeInt(0)
    UsbIpPackets.writeFixedString(out, bus, 32)
    out.flush()
    val input = DataInputStream(getInputStream())
    assertEquals(0x01110003, input.readInt())
    assertEquals(if (success) 0 else 1, input.readInt())
    if (success) {
        input.readFully(ByteArray(Usb.SYSFS_PATH_MAX))
        assertEquals(bus, UsbIpPackets.readFixedString(input, 32))
        input.readFully(ByteArray(24))
    }
}

private fun expectClosed(block: () -> Int) {
    try {
        assertEquals(-1, block())
    } catch (e: SocketTimeoutException) {
        throw AssertionError("Socket stayed open", e)
    } catch (_: IOException) {
        // Reset or a TLS alert is also an explicit rejection.
    }
}

private fun eventually(condition: () -> Boolean) {
    repeat(150) {
        if (condition()) return
        Thread.sleep(20)
    }
    fail("Timed out waiting for server cleanup")
}

class SecureUsbServerTest {
    private val identity = phone()
    private val client = pc()
    private val usb = FakeUsb()
    private val approved = AtomicBoolean(true)
    private val configured = java.util.concurrent.atomic.AtomicInteger()
    private val phases = CopyOnWriteArrayList<SecurePhase>()
    private lateinit var server: SecureUsbServer
    private var port = 0

    private fun serve(expected: String = client.pin, test: () -> Unit) = runBlocking {
        val socket = loopback()
        port = socket.localPort
        server = SecureUsbServer(socket, identity, expected, approved::get, usb, onAuthorizedSocket = {
            check(it.keepAlive)
            configured.incrementAndGet()
        }) { phase, _ -> phases.add(phase) }
        val job = launch(Dispatchers.IO) { server.serve() }
        try {
            test()
        } finally {
            server.close()
            job.join()
        }
    }

    private fun connect(
        ctx: SSLContext = clientContext(client, identity.pin),
        protocol: String = Tls.PROTOCOL
    ): SSLSocket {
        val tls = ctx.socketFactory.createSocket("127.0.0.1", port) as SSLSocket
        tls.soTimeout = 4000
        tls.enabledProtocols = arrayOf(protocol)
        return tls
    }

    private fun reject(ctx: SSLContext, protocol: String = Tls.PROTOCOL) {
        expectClosed {
            connect(ctx, protocol).use {
                it.outputStream.write(devlist)
                it.inputStream.read()
            }
        }
        assertEquals(0, usb.inventories.get())
        assertEquals(0, usb.opened.get())
    }

    @Test fun authenticatedListAndFreshImportOnSameTlsStream() = serve {
        usb.devices = listOf(usb.device, usb.device.copy(busId = "1-3", isShared = false),
            usb.device.copy(busId = "1-4", hasPermission = false))
        connect().use {
            assertEquals(listOf("1-2"), it.list())
            assertEquals(Tls.PROTOCOL, it.session.protocol)
            assertEquals(identity.certificate, it.session.peerCertificates.single())
            assertEquals(client.certificate, it.session.localCertificates.single())
            expectClosed { it.inputStream.read() }
        }
        connect().use { it.attach("1-3", false) }
        connect().use { it.attach("1-4", false) }
        connect().use { it.attach("9-9", false) }
        assertEquals(0, usb.opened.get())
        connect().use { live ->
            live.attach("1-2")
            connect().use { it.attach("1-2", false) }
            assertEquals(1, configured.get())
            expectClosed { connect(clientContext(pc(), identity.pin)).use { it.outputStream.write(devlist); it.inputStream.read() } }
            val output = DataOutputStream(live.outputStream)
            val input = DataInputStream(live.inputStream)
            for (seq in listOf(42, 43)) {
                listOf(Usb.USBIP_CMD_SUBMIT, seq, 0x10002, Usb.USBIP_DIR_IN, 0, 0, 1, 0, 0, 0)
                    .forEach(output::writeInt)
                output.write(byteArrayOf(0x80.toByte(), 8, 0, 0, 0, 0, 1, 0))
                output.flush()
                val header = IntArray(12) { input.readInt() }
                assertArrayEquals(intArrayOf(Usb.USBIP_RET_SUBMIT, seq, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0), header)
                assertEquals(1, input.readUnsignedByte())
            }
            assertEquals(1, usb.opened.get())
            assertEquals(0, usb.released.get())
        }
        eventually { usb.released.get() == 1 }
        assertTrue(phases.containsAll(listOf(SecurePhase.CONNECTING, SecurePhase.VERIFIED, SecurePhase.ATTACHED)))
    }

    @Test fun missingWrongAndChangedPcOrServerPinNeverReachUsb() = serve {
        reject(clientContext(null, identity.pin))
        reject(clientContext(pc(), identity.pin))
        reject(clientContext(client, phone().pin))
        reject(clientContext(client, identity.pin), "TLSv1.2")
        expectClosed {
            Socket("127.0.0.1", port).use {
                it.soTimeout = 3000
                it.getOutputStream().write(devlist)
                // A TLS stack may send a fatal alert before closing on plaintext.
                val input = DataInputStream(it.getInputStream())
                val first = input.read()
                if (first == 21) {
                    input.readUnsignedShort()
                    assertEquals(2, input.readUnsignedShort())
                    assertEquals(2, input.readUnsignedByte())
                    input.readUnsignedByte()
                    input.read()
                } else first
            }
        }
        assertEquals(0, usb.inventories.get())
        eventually { SecurePhase.FAILED in phases }
    }

    @Test fun matchingExpiredLeafStillRejected() {
        val expired = pc(expired = true)
        serve(expired.pin) { reject(clientContext(expired, identity.pin)) }
    }

    @Test fun matchingServerRoleCannotActAsPc() {
        val wrong = phone()
        serve(wrong.pin) { reject(clientContext(wrong, identity.pin)) }
    }

    @Test fun revokeDuringUseRejectsCachedClientEvenAfterRestart() {
        val ctx = clientContext(client, identity.pin)
        serve {
            connect(ctx).use {
                it.attach("1-2")
                approved.set(false)
                server.close()
                expectClosed { it.inputStream.read() }
            }
        }
        assertEquals(usb.opened.get(), usb.released.get())
        approved.set(true)
        val before = usb.inventories.get()
        serve(pc().pin) {
            expectClosed { connect(ctx).use { it.outputStream.write(devlist); it.inputStream.read() } }
            assertEquals(before, usb.inventories.get())
        }
    }

    @Test fun permissionLossReplugAndNetworkRecoveryRecheckPolicy() = serve {
        connect().use {
            it.attach("1-2")
            usb.devices = listOf(usb.device.copy(hasPermission = false))
            expectClosed { it.inputStream.read() }
        }
        eventually { usb.released.get() == 1 }
        connect().use { it.attach("1-2", false) }
        usb.devices = listOf(usb.device.copy(busId = "1-8", attachmentId = 2))
        connect().use { it.attach("1-2", false) }
        connect().use {
            it.attach("1-8")
            server.disconnectAll()
            expectClosed { it.inputStream.read() }
        }
        eventually { usb.released.get() == 2 }
        connect().use {
            it.attach("1-8")
            usb.devices = emptyList()
            server.disconnect("1-8")
            expectClosed { it.inputStream.read() }
        }
        eventually { usb.released.get() == 3 }
        assertEquals(3, configured.get())
    }

    @Test fun authorizationIsRecheckedAfterTlsAndBeforeUsb() = serve {
        connect().use {
            it.startHandshake()
            eventually { SecurePhase.VERIFIED in phases }
            approved.set(false)
            expectClosed {
                it.outputStream.write(devlist)
                it.inputStream.read()
            }
        }
        assertEquals(0, usb.inventories.get())
        assertEquals(0, usb.opened.get())
    }

    @Test fun saturatedHandshakeLimitRejectsExcessWithoutUsb() = serve {
        val idle = List(8) { Socket("127.0.0.1", port) }
        try {
            eventually { phases.count { it == SecurePhase.CONNECTING } >= 8 }
            Socket("127.0.0.1", port).use {
                it.soTimeout = 3000
                expectClosed { it.getInputStream().read() }
            }
            assertEquals(0, usb.inventories.get())
        } finally {
            idle.forEach { it.close() }
        }
    }

    @Test fun stalledHandshakeDoesNotBlockOthersOrSurviveShutdown() = serve {
        Socket("127.0.0.1", port).use {
            it.soTimeout = 3000
            connect().use { tls -> assertEquals(listOf("1-2"), tls.list()) }
            server.close()
            expectClosed { it.getInputStream().read() }
        }
    }

    @Test fun secureListingUsesTheDeviceRevisionBeforeAnyImport() {
        assertEquals(0x0543, UsbHostManager.listedRevision("5.43"))
        assertEquals(0x1209, UsbHostManager.listedRevision("12.09"))
        assertEquals(0x0100, UsbHostManager.listedRevision("unknown"))
        assertEquals(0x0100, UsbHostManager.listedRevision("100.00"))
    }

    @Test fun restoreRequiresExactLocalKeyAndPersistentUniqueDevice() {
        val key = UsbSelection(1, 2, "synthetic", 3)
        val selection = key.key(listOf(key))
        val policy = Pairing(true, identity.pin, client.pin, selection)
        assertEquals(policy, Pairing.restore(policy.encode()))
        assertFalse(policy.trusts(phone().pin, client.pin))
        assertFalse(policy.trusts(identity.pin, ""))
        assertThrows(IllegalArgumentException::class.java) { Pairing.restore("||invalid".toByteArray()) }
        assertEquals(selection, key.copy(attachment = 5).key(emptyList()))
        assertNotEquals(selection, key.copy(serial = "other").key(emptyList()))
        for (other in listOf(key.copy(attachment = 7), key.copy(attachment = 9, serial = ""))) {
            val temp = key.key(listOf(key, other))
            assertNotEquals(selection, temp)
            assertNull(Pairing.restore(policy.copy(selected = temp).encode()).selected)
        }
        assertTrue(UsbSelection.ambiguous(selection, listOf(key, key.copy(attachment = 5))))
        assertFalse(UsbSelection.ambiguous(selection, listOf(key, key.copy(serial = "second", attachment = 5))))
        val noSerial = key.copy(serial = "")
        assertNotEquals(noSerial.key(emptyList()), noSerial.copy(attachment = 4).key(emptyList()))
        for (serial in listOf("", "  ")) {
            val first = key.copy(serial = serial)
            val temporary = policy.copy(selected = first.key(listOf(first)))
            assertNull(Pairing.restore(temporary.encode()).selected)
            val replug = first.copy(attachment = 11)
            assertNotEquals(temporary.selected, replug.key(listOf(replug)))
        }
    }

    @Test fun legacyProbesCannotConnectWhenProtected() {
        val sockets = LegacySockets { false }
        loopback().use { trap ->
            trap.soTimeout = 150
            sockets.socket().use {
                assertThrows(IOException::class.java) { it.connect(trap.localSocketAddress) }
            }
            assertThrows(SocketTimeoutException::class.java) { trap.accept() }
        }
    }
}
