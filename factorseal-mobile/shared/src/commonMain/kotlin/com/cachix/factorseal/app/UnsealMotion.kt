package com.cachix.factorseal.app

import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.TimeMark

data class UnsealMotion(
    val started: TimeMark,
    val outcome: Outcome? = null,
) {
    enum class Result { Opened, Refused }

    data class Outcome(
        val result: Result,
        val at: Duration,
    )

    fun elapsed(): Duration = started.elapsedNow()

    fun opened(): UnsealMotion = settle(Result.Opened)

    fun refused(): UnsealMotion = settle(Result.Refused)

    private fun settle(result: Result): UnsealMotion = if (outcome != null) this else copy(outcome = Outcome(result, elapsed()))

    fun sinceOutcome(elapsed: Duration): Duration {
        val at = outcome?.at ?: return Duration.ZERO
        return (elapsed - maxOf(at, SEATED)).coerceAtLeast(Duration.ZERO)
    }

    fun holdRemaining(elapsed: Duration = elapsed()): Duration {
        val opened = outcome?.takeIf { it.result == Result.Opened } ?: return Duration.ZERO
        return (maxOf(opened.at, SEATED) + OPENED - elapsed).coerceAtLeast(Duration.ZERO)
    }

    fun finished(elapsed: Duration): Boolean = outcome?.result == Result.Refused && sinceOutcome(elapsed) >= REFUSED

    companion object {
        val SEATED = 950.milliseconds
        val TURN = 450.milliseconds
        val OPENED = 600.milliseconds
        val REFUSED = 1550.milliseconds
    }
}
