package com.usbanywhere.security

import android.app.Application
import android.os.Build
import android.util.AtomicFile
import com.usbanywhere.data.AppPreferences
import com.usbanywhere.gaming.sunshine.SunshineHandoffManager
import com.usbanywhere.server.UsbIpServerService
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.io.File
import javax.net.ssl.SSLContext

internal data class Pairing(
    val secure: Boolean = false,
    val phone: String? = null,
    val pc: String? = null,
    val selected: String? = null,
    val failed: Boolean = false
) {
    fun trusts(local: String, remote: String) =
        secure && !failed && phone == local && pc == remote &&
            TlsSocketFactoryHelper.normalize(remote) == remote && remote != local

    fun encode() = listOf(phone, pc, selected?.takeUnless { it.startsWith("plug-") })
        .joinToString("|") { it.orEmpty() }.toByteArray()

    companion object {
        fun restore(bytes: ByteArray): Pairing {
            val fields = bytes.decodeToString().split('|')
            require(fields.size == 3)
            val (phone, pc, selected) = fields.map { value ->
                value.ifEmpty { null }?.also { require(TlsSocketFactoryHelper.normalize(it) == it) }
            }
            require(pc == null || phone != null && phone != pc)
            require(selected == null || pc != null)
            return Pairing(true, phone, pc, selected)
        }
    }
}

/** One trusted PC with one local selection. Neither is inherited from USB history. */
internal class SecurePairing(private val context: Application) {
    private val record = AtomicFile(File(context.noBackupFilesDir, "pairing-v1"))
    private val mutable = MutableStateFlow(read())
    val state = mutable.asStateFlow()
    val legacy = com.usbanywhere.client.LegacySockets { !state.value.secure }
    val supported = Build.VERSION.SDK_INT >= 29 && runCatching {
        TlsSocketFactoryHelper.PROTOCOL in SSLContext.getInstance("TLS").apply {
            init(null, null, null)
        }.supportedSSLParameters.protocols
    }.getOrDefault(false)

    private fun read(): Pairing = try {
        when {
            record.baseFile.exists() -> Pairing.restore(record.readFully())
            AppPreferences.secureRequired(context) -> Pairing(secure = true, failed = true)
            else -> Pairing()
        }
    } catch (_: Exception) {
        Pairing(secure = true, failed = true)
    }

    @Synchronized
    private fun save(next: Pairing) {
        // The preference is a second, fail-closed marker if a restore loses the no-backup record.
        try {
            if (next.secure) {
                AppPreferences.requireSecure(context, true)
                val stream = record.startWrite()
                try {
                    stream.write(next.encode())
                    record.finishWrite(stream)
                    check(record.readFully().contentEquals(next.encode()))
                } catch (e: Exception) {
                    record.failWrite(stream)
                    throw e
                }
            } else {
                record.delete()
                check(!record.baseFile.exists())
                AppPreferences.requireSecure(context, false)
            }
            mutable.value = next
        } catch (_: Exception) {
            mutable.value = Pairing(secure = true, failed = true)
            UsbIpServerService.stopForPolicyChange()
            // Do not resurrect an old grant on restart after a failed revocation write.
            record.delete()
            runCatching { AndroidServerKey.remove() }
        }
    }

    @Synchronized
    fun mode(secure: Boolean) {
        if (secure == state.value.secure) return
        UsbIpServerService.stopForPolicyChange()
        SunshineHandoffManager.shutdown()
        save(Pairing(secure))
        if (state.value.secure) legacy.closeAll() else SunshineHandoffManager.initialize(context)
    }

    @Synchronized
    fun identity(replace: Boolean = false): ServerIdentity? {
        if (!supported || !state.value.secure) return null
        if (replace) {
            UsbIpServerService.stopForPolicyChange()
            save(Pairing(secure = true))
        }
        val before = state.value
        return try {
            val key = when {
                replace -> AndroidServerKey.create()
                before.phone == null -> runCatching { AndroidServerKey.load() }.getOrElse { AndroidServerKey.create() }
                else -> AndroidServerKey.load()
            }
            if (key.pin != before.phone || before.failed) {
                if (before.pc != null) UsbIpServerService.stopForPolicyChange()
                save(Pairing(true, key.pin))
            }
            key.takeIf { state.value.phone == it.pin }
        } catch (_: Exception) {
            if (before.pc != null) UsbIpServerService.stopForPolicyChange()
            save(Pairing(secure = true, failed = true))
            null
        }
    }

    @Synchronized
    fun approve(phone: String, input: String) {
        val before = state.value
        val pc = TlsSocketFactoryHelper.normalize(input) ?: return
        if (!before.secure || before.failed || before.phone != phone || pc == phone || before.pc != null) return
        save(before.copy(pc = pc))
    }

    @Synchronized
    fun revoke() {
        val before = state.value
        if (!before.secure) return
        UsbIpServerService.stopForPolicyChange()
        save(before.copy(pc = null, selected = null))
    }

    @Synchronized
    fun select(pc: String, selection: String?) {
        val before = state.value
        if (before.pc != pc || !before.secure || before.failed) return
        if (selection == before.selected) return
        save(before.copy(selected = selection))
        UsbIpServerService.closeSessions()
    }
}
