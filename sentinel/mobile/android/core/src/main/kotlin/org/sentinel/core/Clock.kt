package org.sentinel.core

/** Time source (Unix seconds); injectable for tests. */
fun interface Clock {
    fun now(): Long

    companion object {
        val SYSTEM = Clock { System.currentTimeMillis() / 1000 }
    }
}

internal fun Long.u(): ULong = this.toULong()
