package com.usbanywhere.server

import com.usbanywhere.security.TlsSocketFactoryHelper

/** Never persist a bus number or a VID/PID-only match as authority to share a future device. */
internal data class UsbSelection(val vendor: Int, val product: Int, val serial: String, val attachment: Long) {
    companion object {
        fun ambiguous(selected: String, devices: Collection<UsbSelection>) =
            !selected.startsWith("plug-") && devices.count { it.serial.isNotBlank() && it.key(emptyList()) == selected } > 1

        fun model(vendor: Int, product: Int) = vendor.toString(16).padStart(4, '0') + product.toString(16).padStart(4, '0')
    }

    fun key(devices: Collection<UsbSelection>): String {
        if (serial.isBlank() || devices.any {
                it.attachment != attachment && it.vendor == vendor && it.product == product &&
                    (it.serial.isBlank() || it.serial == serial)
            }) return "plug-$attachment"
        return model(vendor, product) + TlsSocketFactoryHelper.sha256(serial.toByteArray()).take(56)
    }
}
