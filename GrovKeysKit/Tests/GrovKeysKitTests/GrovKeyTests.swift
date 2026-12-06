// The keys Grov Keys signs grov sign-ins with, all in the Secure Enclave and none in the keychain:
// ML-DSA-65 (FIPS 204) on macOS 26, and the P-256 key on any Mac. Each is named by `sha256:` and
// the hex of SHA-256 over its raw public key. The expected keys and signatures come from the Rust
// crates a grov host checks with (`ml-dsa`, `p256`), made by scripts/key-vectors.
import Crypto
import Foundation
import GrovKeysKit
import Testing

#if canImport(CryptoKit)
  import CryptoKit
#endif

struct KeyVectors: Decodable {
  struct MLDSA: Decodable { let seed, publicKey, signature: String }
  struct P256: Decodable { let privateKey, publicKey, signature: String }
  let message: String
  let mlDsa65: MLDSA
  let p256: P256

  static func load() throws -> KeyVectors {
    try JSONDecoder().decode(KeyVectors.self, from: fixture("key-vectors.json"))
  }
}

@Suite struct GrovKeyTests {
  @Test func aP256KeySignsTheMessagesSHA256AsFixedWidthRS() throws {
    let v = try KeyVectors.load()
    let device = MemoryKey(try P256.Signing.PrivateKey(rawRepresentation: Data(hex: v.p256.privateKey)))
    let key = P256DeviceKey(device)
    #expect(key.publicKey.algorithm == .p256)
    #expect(key.publicKey.raw.hex == v.p256.publicKey)
    let message = Data(hex: v.message)
    let signature = try key.signature(for: message, reason: "sign in to grov.sh")
    #expect(signature.count == 64)
    let verifier = try P256.Signing.PublicKey(x963Representation: Data(hex: v.p256.publicKey))
    #expect(verifier.isValidSignature(try P256.Signing.ECDSASignature(rawRepresentation: signature), for: message))
    #expect(device.reasons == ["sign in to grov.sh"])
  }

  @Test func fingerprintsAreSHA256HexOfTheRawPublicKey() throws {
    let v = try KeyVectors.load()
    // Worked out apart from Grov Keys: sha256sum of each raw public key.
    #expect(
      GrovPublicKey(algorithm: .mlDsa65, raw: Data(hex: v.mlDsa65.publicKey)).fingerprint
        == "sha256:2f40048b7202cf1d33e0af88f0695e076d00fea5be3d201d667021afe09c23c1")
    let p256 = MemoryKey(try P256.Signing.PrivateKey(rawRepresentation: Data(hex: v.p256.privateKey)))
    #expect(
      P256DeviceKey(p256).publicKey.fingerprint
        == "sha256:d8c6b0c7044fabbbfe6c30529fdea262f35a66bb454cd3235353f1dd3b5a4931")
  }

  @Test func algorithmsGoByTheNamesGrovHostsUse() {
    #expect(GrovKeyAlgorithm.allCases.map(\.rawValue) == ["ml-dsa-65", "p256"])
  }

  #if canImport(CryptoKit) && compiler(>=6.2)
    /// Apple's ML-DSA-65 is FIPS 204's: the key a seed makes is the Rust crate's, byte for byte,
    /// and a signature the crate makes verifies. So the raw public key Grov Keys sends is one a
    /// grov host reads.
    @Test(.enabled(if: ProcessInfo.processInfo.isOperatingSystemAtLeast(.init(majorVersion: 26, minorVersion: 0, patchVersion: 0))))
    func applesMLDSA65IsTheOneGrovHostsCheck() throws {
      guard #available(macOS 26, iOS 26, *) else { return }
      let v = try KeyVectors.load()
      let key = try MLDSA65.PrivateKey(seedRepresentation: Data(hex: v.mlDsa65.seed), publicKey: nil)
      #expect(key.publicKey.rawRepresentation.hex == v.mlDsa65.publicKey)
      #expect(key.publicKey.isValidSignature(signature: Data(hex: v.mlDsa65.signature), for: Data(hex: v.message)))
    }

    /// The ML-DSA-65 key Grov Keys makes is in the Secure Enclave and signs a sign-in a grov host
    /// accepts. Only on a developer's Mac (CI's have no Secure Enclave), with
    /// GROV_KEYS_ENCLAVE_TESTS=1, and Touch ID asks once.
    @Test(.enabled(if: ProcessInfo.processInfo.environment["GROV_KEYS_ENCLAVE_TESTS"] == "1"))
    func theSecureEnclavesMLDSA65KeySigns() throws {
      guard #available(macOS 26, *) else { return }
      let dir = try shortTemporaryFolder()
      defer { try? FileManager.default.removeItem(atPath: dir) }
      let store = SecureEnclaveMLDSAKeyStore(folder: dir)
      #expect(store.keys().isEmpty)
      let made = try store.makeKey()
      #expect(store.keys().map(\.publicKey) == [made.publicKey])
      #expect(made.publicKey.algorithm == .mlDsa65)
      let message = Data("grov-auth-v1\nhost grov.sh".utf8)
      let signature = try made.signature(for: message, reason: "test")
      let verifier = try MLDSA65.PublicKey(rawRepresentation: made.publicKey.raw)
      #expect(verifier.isValidSignature(signature: signature, for: message))
    }
  #endif
}
