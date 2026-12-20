package com.usbanywhere.server

import com.usbanywhere.data.UsbExportedDevice
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.Socket

internal class AndroidUsbBackend(
    private val host: UsbHostManager,
    private val pc: String,
    private val trusted: () -> Boolean,
    private val packet: (Long, Long) -> Unit
) : SecureUsbBackend {
    override fun inventory() = host.secureInventory(pc)

    override fun open(device: UsbExportedDevice): UsbLease? {
        val bus = device.busId
        val connection = host.openApproved(device, pc, trusted) ?: return null
        val original = device
        return object : UsbLease {
            override val device by lazy { host.refineDevice(bus, connection) ?: original }

            override fun transfer(socket: Socket, input: DataInputStream, output: DataOutputStream, current: () -> Boolean) {
                streamUrbs(socket, host, packet, input, output, bus, connection, current)
            }

            override fun close() {
                host.closeDevice(bus, connection)
                host.refreshDevices()
            }
        }
    }
}
