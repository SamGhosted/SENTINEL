package org.sentinel.core

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.sentinel.core.ffi.Assistant
import org.sentinel.core.ffi.DeviceCapabilities
import org.sentinel.core.ffi.EmergencyContact
import org.sentinel.core.ffi.ModelInfo
import org.sentinel.core.ffi.NativeGenerator
import org.sentinel.core.ffi.aiModelDecision

/** AI level 2 through the FFI, with a Kotlin "model" (callback interface). */
class AssistantTest {
    private val doc = """{"meta":{"id":"eau","kind":"Academy","title":"Eau potable","lang":"fr","path":"eau.md",
        "owner":"Croix-Rouge","validated_at":1,"review_at":4000000000,"medical":false},
        "sections":[{"heading":"Stocker","text":"Prévoir 3 litres d'eau par personne et par jour."}]}"""
    private val assistant = Assistant(listOf(doc.toByteArray()), listOf(EmergencyContact("Urgences", "112")), NOW.toULong())

    private class Model(val out: String) : NativeGenerator {
        var calls = 0
        override fun generate(prompt: String, maxTokens: UInt): String {
            calls++
            return out
        }
    }

    @Test
    fun groundedSummaryCitedAndEmergencyNeverGenerated() {
        val m = Model("Prévoyez 3 litres d'eau par personne et par jour [1].")
        val a = assistant.askWithModel("combien d'eau stocker", 3u, NOW.toULong(), m)
        assertTrue(a.summary.contains("[1]") && a.withheld.isEmpty() && a.citations.isNotEmpty())
        val e = assistant.askWithModel("il ne respire plus", 3u, NOW.toULong(), m)
        assertEquals("vital-emergency", e.withheld)
        assertEquals("112", e.emergency.single().number)
        assertEquals(1, m.calls, "the model is not called for a vital emergency")
        val liar = assistant.askWithModel("combien d'eau stocker", 3u, NOW.toULong(), Model("Appelez le 0800 000 000 [1]."))
        assertEquals("ungrounded", liar.withheld)
        assertEquals("model-unavailable", assistant.askWithModel("combien d'eau stocker", 3u, NOW.toULong(), null).withheld)
    }

    @Test
    fun modelOnlyOnCapableDevices() {
        val model = ModelInfo(800u, 4096u, "00".repeat(32))
        val good = DeviceCapabilities(6144u, 8000u, 8u, 80u.toUByte(), true, true)
        assertEquals("allowed", aiModelDecision(good, model))
        assertEquals("not-capable", aiModelDecision(good.copy(ramMb = 2048u), model))
        assertEquals("later", aiModelDecision(good.copy(unmetered = false), model))
    }
}
