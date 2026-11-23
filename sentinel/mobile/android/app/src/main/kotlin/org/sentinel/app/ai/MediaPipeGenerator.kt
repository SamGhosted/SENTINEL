package org.sentinel.app.ai

import android.content.Context
import com.google.mediapipe.tasks.genai.llminference.LlmInference
import org.sentinel.core.ffi.FfiException
import org.sentinel.core.ffi.NativeGenerator

/**
 * AI level 2 on the phone: MediaPipe LLM Inference running the model file
 * the signed country pack offers (already verified against its SHA-256 by
 * the core, see ModelManager). Fully offline.
 *
 * This class only generates text. Every safety rule stays in the core
 * (sentinel_modules::ai2): no generation for a vital emergency, prompt made
 * of validated passages only, citations checked, anything new (numbers,
 * links, figures) discarded — the user then sees the exact quotes.
 */
class MediaPipeGenerator(context: Context, modelPath: String) : NativeGenerator, AutoCloseable {
    private val llm: LlmInference = LlmInference.createFromOptions(
        context,
        LlmInference.LlmInferenceOptions.builder()
            .setModelPath(modelPath)
            .setMaxTokens(1024)
            .build(),
    )

    override fun generate(prompt: String, maxTokens: UInt): String =
        try {
            llm.generateResponse(prompt).take(maxTokens.toInt() * 8)
        } catch (e: Exception) {
            throw FfiException.Internal()
        }

    override fun close() = llm.close()
}
