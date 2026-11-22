import Foundation
import SentinelFFI
#if canImport(FoundationModels)
import FoundationModels
#endif

/// AI level 2 on iPhone: Apple's on-device foundation model (iOS 26, Apple
/// Intelligence), with nothing to download and nothing sent off the phone.
///
/// This class only generates text. Every safety rule stays in the core
/// (sentinel_modules::ai2): no generation for a vital emergency, a prompt
/// made of validated passages only, citations checked, anything new
/// (numbers, links, figures) discarded — the user then sees the exact quotes.
/// Returns nil where the system model is not available (older iOS, Apple
/// Intelligence off, unsupported device): the assistant stays at level 1.
enum SystemModel {
    static func generator() -> NativeGenerator? {
        #if canImport(FoundationModels)
        if #available(iOS 26.0, *) {
            if case .available = SystemLanguageModel.default.availability { return SystemModelGenerator() }
        }
        #endif
        return nil
    }
}

#if canImport(FoundationModels)
/// The result of one generation, handed from the async task to the caller.
private final class Outcome: @unchecked Sendable {
    private let lock = NSLock()
    private var value: String?
    func set(_ v: String?) { lock.lock(); value = v; lock.unlock() }
    func get() -> String? { lock.lock(); defer { lock.unlock() }; return value }
}

@available(iOS 26.0, *)
final class SystemModelGenerator: NativeGenerator, @unchecked Sendable {
    func generate(prompt: String, maxTokens: UInt32) throws -> String {
        // The core calls synchronously, off the main thread.
        let done = DispatchSemaphore(value: 0)
        let out = Outcome()
        let limit = Int(maxTokens)
        Task.detached {
            let session = LanguageModelSession()
            let r = try? await session.respond(to: prompt, options: GenerationOptions(maximumResponseTokens: limit))
            out.set(r?.content)
            done.signal()
        }
        guard done.wait(timeout: .now() + 60) == .success, let text = out.get() else { throw FfiError.Internal }
        return text
    }
}
#endif
