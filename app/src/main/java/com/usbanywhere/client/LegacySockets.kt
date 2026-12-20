package com.usbanywhere.client

import java.net.Socket
import java.util.concurrent.ConcurrentHashMap

/** Includes short-lived inventory/control probes as well as any attached legacy tunnel. */
class LegacySockets(private val allowed: () -> Boolean) {
    private val active = ConcurrentHashMap.newKeySet<Socket>()

    fun socket(): Socket = object : Socket() {
        override fun close() {
            active.remove(this)
            super.close()
        }
    }.also {
        active.add(it)
        if (!allowed()) it.close()
    }

    fun closeAll() = active.forEach { it.close() }
}
