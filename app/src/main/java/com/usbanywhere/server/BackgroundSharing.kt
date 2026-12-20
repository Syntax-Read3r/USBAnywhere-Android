package com.usbanywhere.server

/** One instance per service run. All times are elapsed realtime, including sleep. */
internal class BackgroundSharing(private val started: Long) {
    private var renewAt = started
    private var extended: Boolean? = null

    // Preserve the original 12-hour limit unless the user opts into extended secure sharing.
    // Each renewal is bounded so a stalled monitor cannot hold the CPU indefinitely.
    fun nextTimeout(now: Long, secure: Boolean, enabled: Boolean, held: Boolean): Long? {
        val extend = secure && enabled
        val remaining = started + 12 * 60 * 60_000L - now
        if (!extend && remaining <= 0) return if (held) 0L else null
        if (extend == extended && held && now < renewAt) return null
        extended = extend
        renewAt = if (extend) now + 10 * 60_000L else started + 12 * 60 * 60_000L
        return if (extend) 15 * 60_000L else remaining
    }
}
