import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import SentinelFFI

/// Fetches bytes for the pack downloader. Untrusted: the Rust core verifies
/// every manifest and chunk. Returns nil on any failure.
public protocol Transport {
    func get(_ url: String, maxBytes: Int) -> Data?
}

/// HTTPS only, nothing that identifies the phone: ephemeral session (no
/// cookie, no cache), fixed user agent, bounded size. The only network
/// code of the app.
public final class HTTPSTransport: Transport {
    private let session: URLSession

    public init() {
        let c = URLSessionConfiguration.ephemeral
        c.httpCookieStorage = nil
        c.urlCache = nil
        c.timeoutIntervalForRequest = 30
        c.httpAdditionalHeaders = ["User-Agent": "SENTINEL", "Accept": "application/octet-stream"]
        session = URLSession(configuration: c)
    }

    public func get(_ url: String, maxBytes: Int) -> Data? {
        guard let u = URL(string: url), u.scheme == "https" else { return nil }
        let done = DispatchSemaphore(value: 0)
        var out: Data?
        session.dataTask(with: u) { data, response, _ in
            if let r = response as? HTTPURLResponse, r.statusCode == 200, let d = data, d.count <= maxBytes {
                out = d
            }
            done.signal()
        }.resume()
        done.wait()
        return out
    }
}

/// The SENTINEL server's pack routes (GET /v1/packs/{CC}, GET /v1/chunks/{sha256}).
public final class PackServer: ChunkFetcher {
    public static let maxManifest = 4 * 1024 * 1024
    public static let chunkSize = 64 * 1024
    private let base: String
    private let transport: Transport

    public init(baseURL: String, transport: Transport = HTTPSTransport()) {
        var b = baseURL
        while b.hasSuffix("/") { b.removeLast() }
        base = b
        self.transport = transport
    }

    public func manifest(country: String) -> Data? {
        guard country.count == 2, country.allSatisfy({ ("A"..."Z").contains($0) }) else { return nil }
        return transport.get("\(base)/v1/packs/\(country)", maxBytes: Self.maxManifest)
    }

    public func fetch(hash: String) -> Data? {
        guard hash.count == 64, hash.allSatisfy({ $0.isHexDigit && !$0.isUppercase }) else { return nil }
        return transport.get("\(base)/v1/chunks/\(hash)", maxBytes: Self.chunkSize)
    }
}

/// What the verified packs give the app.
public struct PackContents {
    public var installed: [InstalledPack] = []
    /// Emergency numbers of the packs (empty: the app's built-in fallback).
    public var emergency: [EmergencyContact] = []
    /// Assistant, ACADEMY and FITNESS documents (the JSON files under docs/).
    public var documents: [Data] = []
    public init() {}
}

/// Result of a pack operation, for the UI.
public enum PackResult: Equatable {
    case installed(country: String, version: UInt64)
    /// The offered version is not newer than the installed one.
    case upToDate
    /// Server unreachable, or no pack for this country.
    case unreachable
    /// Verification failed: nothing was installed.
    case refused
}

func packRefusal(_ e: Error) -> PackResult {
    "\(e)".contains("rollback") ? .upToDate : .refused
}
