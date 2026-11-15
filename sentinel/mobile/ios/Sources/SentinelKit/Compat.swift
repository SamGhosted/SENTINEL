// Portability: SentinelKit builds on Apple platforms (Combine, for SwiftUI)
// and on Linux (`swift test` in CI and development, no Combine there).
#if !canImport(Combine)
public protocol ObservableObject: AnyObject {}

@propertyWrapper
public struct Published<Value> {
    public var wrappedValue: Value
    public init(wrappedValue: Value) { self.wrappedValue = wrappedValue }
}
#endif
