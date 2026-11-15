package org.sentinel.core

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/** A message in a conversation. */
data class ChatMessage(
    val id: String,
    /** Fingerprint (hex) of the other person. */
    val peer: String,
    val outgoing: Boolean,
    val body: String,
    val sentAt: Long,
    /** "pending", "in-transit", "relay-acked", "delivered", "failed" (outgoing). */
    val status: String = if (outgoing) "pending" else "received",
)

/** Conversations displayed by the UI (state lives in the Rust core). */
class Conversations {
    private val state = MutableStateFlow<List<ChatMessage>>(emptyList())
    val messages: StateFlow<List<ChatMessage>> = state.asStateFlow()

    fun with(peer: String): List<ChatMessage> = state.value.filter { it.peer == peer }

    internal fun add(m: ChatMessage) {
        if (state.value.any { it.id == m.id && it.peer == m.peer }) return
        state.value = (state.value + m).sortedBy { it.sentAt }
    }

    internal fun setStatus(id: String, status: String) {
        state.value = state.value.map { if (it.id == id && it.outgoing) it.copy(status = status) else it }
    }

    internal fun replaceAll(all: List<ChatMessage>) {
        state.value = all.sortedBy { it.sentAt }
    }
}
