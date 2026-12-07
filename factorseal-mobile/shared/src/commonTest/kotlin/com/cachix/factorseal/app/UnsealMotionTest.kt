package com.cachix.factorseal.app

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.TestTimeSource

class UnsealMotionTest {
    private val time = TestTimeSource()

    @Test
    fun anEarlyAnswerWaitsUntilTheKeyIsSeated() {
        val motion = UnsealMotion(time.markNow())
        time += 100.milliseconds
        val refused = motion.refused()
        assertEquals(Duration.ZERO, refused.sinceOutcome(500.milliseconds))
        assertFalse(refused.finished(500.milliseconds))
        assertEquals(200.milliseconds, refused.sinceOutcome(UnsealMotion.SEATED + 200.milliseconds))
    }

    @Test
    fun theSealedScreenStaysUntilTheKeyHasTurned() {
        val motion = UnsealMotion(time.markNow())
        time += 1200.milliseconds
        val opened = motion.opened()
        assertEquals(UnsealMotion.OPENED, opened.holdRemaining())
        time += 700.milliseconds
        assertEquals(Duration.ZERO, opened.holdRemaining())
    }

    @Test
    fun theFirstAnswerWins() {
        val motion = UnsealMotion(time.markNow()).refused()
        time += 1.milliseconds
        assertEquals(UnsealMotion.Result.Refused, motion.opened().outcome?.result)
        assertTrue(motion.finished(UnsealMotion.SEATED + UnsealMotion.REFUSED))
    }
}
