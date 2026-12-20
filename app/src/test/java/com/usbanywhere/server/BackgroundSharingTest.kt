package com.usbanywhere.server

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class BackgroundSharingTest {
    private val minute = 60_000L
    private val limit = 720 * minute

    @Test fun legacyAndStandardSharingKeepOriginalDeadline() {
        for ((secure, enabled) in listOf(false to true, true to false, false to false)) {
            val policy = BackgroundSharing(100)
            assertEquals(limit, policy.nextTimeout(100, secure, enabled, false))
            assertNull(policy.nextTimeout(101, secure, enabled, true))
            assertEquals(100L, policy.nextTimeout(limit, secure, enabled, false))
            assertNull(policy.nextTimeout(limit + 100, secure, enabled, false))
        }
    }

    @Test fun extendedSessionRenewsOnlyWhenNeededAndRestoresOriginalLimit() {
        val policy = BackgroundSharing(0)
        assertEquals(15 * minute, policy.nextTimeout(0, true, true, false))
        assertNull(policy.nextTimeout(9 * minute, true, true, true))
        assertEquals(15 * minute, policy.nextTimeout(10 * minute, true, true, true))
        assertEquals(15 * minute, policy.nextTimeout(11 * minute, true, true, false))
        assertEquals(limit - 12 * minute, policy.nextTimeout(12 * minute, true, false, true))
        assertEquals(15 * minute, policy.nextTimeout(limit + 1, true, true, false))
        assertEquals(0L, policy.nextTimeout(limit + 2, true, false, true))
        assertNull(policy.nextTimeout(limit + 3, true, false, false))
    }
}
