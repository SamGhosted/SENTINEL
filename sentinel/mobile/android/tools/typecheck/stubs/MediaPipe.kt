// Signatures of com.google.mediapipe:tasks-genai 0.10.35, read with javap
// from the published AAR (the typecheck project cannot consume an AAR).
package com.google.mediapipe.tasks.genai.llminference

class LlmInference private constructor() : AutoCloseable {
    abstract class LlmInferenceOptions {
        abstract class Builder {
            abstract fun setModelPath(path: String): Builder
            abstract fun setMaxTokens(n: Int): Builder
            fun build(): LlmInferenceOptions = TODO()
        }
        companion object { @JvmStatic fun builder(): Builder = TODO() }
    }
    fun generateResponse(prompt: String): String = TODO()
    override fun close() {}
    companion object {
        @JvmStatic fun createFromOptions(context: android.content.Context, options: LlmInferenceOptions): LlmInference = TODO()
    }
}
