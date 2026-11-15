import Foundation
import Security
import SentinelFFI

/// Wraps the database key with a P-256 key held in the **Secure Enclave**
/// (non-exportable), using Apple's standard ECIES (X9.63 KDF + AES-GCM).
/// On devices without a Secure Enclave (simulator) the key lives in the
/// Keychain, this-device-only. The purpose is authenticated with the key
/// (it is part of the ECIES plaintext and checked on unwrap).
final class KeychainVault: NativeVault, @unchecked Sendable {
    private let tag = Data("org.sentinel.vault.v1".utf8)
    private let algorithm = SecKeyAlgorithm.eciesEncryptionCofactorVariableIVX963SHA256AESGCM

    private func privateKey() throws -> SecKey {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnRef as String: true,
        ]
        var item: CFTypeRef?
        if SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess, let k = item {
            return (k as! SecKey)
        }
        func attributes(enclave: Bool) -> [String: Any] {
            var access: SecAccessControl?
            access = SecAccessControlCreateWithFlags(
                nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
                enclave ? .privateKeyUsage : [], nil)
            var a: [String: Any] = [
                kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
                kSecAttrKeySizeInBits as String: 256,
                kSecPrivateKeyAttrs as String: [
                    kSecAttrIsPermanent as String: true,
                    kSecAttrApplicationTag as String: tag,
                    kSecAttrAccessControl as String: access as Any,
                ],
            ]
            if enclave { a[kSecAttrTokenID as String] = kSecAttrTokenIDSecureEnclave }
            return a
        }
        var error: Unmanaged<CFError>?
        if let k = SecKeyCreateRandomKey(attributes(enclave: true) as CFDictionary, &error) { return k }
        if let k = SecKeyCreateRandomKey(attributes(enclave: false) as CFDictionary, &error) { return k }
        throw FfiError.Internal
    }

    private func framed(_ purpose: String, _ key: Data) -> Data {
        let p = Data(purpose.utf8)
        return Data([UInt8(p.count)]) + p + key
    }

    func wrap(purpose: String, key: Data) throws -> Data {
        guard let pub = SecKeyCopyPublicKey(try privateKey()),
              let out = SecKeyCreateEncryptedData(pub, algorithm, framed(purpose, key) as CFData, nil)
        else { throw FfiError.Internal }
        return out as Data
    }

    func unwrap(purpose: String, wrapped: Data) throws -> Data {
        guard let plain = SecKeyCreateDecryptedData(try privateKey(), algorithm, wrapped as CFData, nil) as Data?,
              let n = plain.first, plain.count > 1 + Int(n),
              plain.subdata(in: 1..<(1 + Int(n))) == Data(purpose.utf8)
        else { throw FfiError.Internal }
        return plain.subdata(in: (1 + Int(n))..<plain.count)
    }
}
