// Grov Keys' own keys, with no SSH in them: SLH-DSA-SHA2-128s first, P-256 (the Secure Enclave's)
// and Ed25519 after it, each named by `sha256:` and the hex of SHA-256 over its raw public key.
// The expected keys and signatures come from the Rust crates grov's host checks with
// (`slh-dsa =0.2.0`, as grov-service and grov-log pin it; `ed25519-dalek`; `p256`), made by
// scripts/key-vectors.
import Crypto
import Foundation
import GrovKeysKit
import Testing

struct KeyVectors: Decodable {
  struct SLHDSA: Decodable {
    let seed, publicKey, deterministicSignature, randomizer, hedgedSignature: String
  }
  struct Ed25519: Decodable { let seed, publicKey, signature: String }
  struct P256: Decodable { let privateKey, publicKey, signature: String }
  let message: String
  let slhDsa: SLHDSA
  let ed25519: Ed25519
  let p256: P256

  static func load() throws -> KeyVectors {
    try JSONDecoder().decode(KeyVectors.self, from: fixture("key-vectors.json"))
  }
}

@Suite struct GrovKeyTests {
  @Test func anSLHDSAKeyFromItsSeedsIsTheOneGrovsCrateMakes() throws {
    let v = try KeyVectors.load()
    let key = try SLHDSAKey(seeds: Data(hex: v.slhDsa.seed))
    #expect(key.publicKey.algorithm == .slhDsaSha2_128s)
    #expect(key.publicKey.raw.hex == v.slhDsa.publicKey)
    // The secret key is SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root, and makes the same key again.
    #expect(try SLHDSAKey(secretKey: key.secretKey).publicKey == key.publicKey)
  }

  @Test func slhDsaSignsByteForByteAsGrovsCrate() throws {
    let v = try KeyVectors.load()
    let key = try SLHDSAKey(seeds: Data(hex: v.slhDsa.seed))
    let message = Data(hex: v.message)
    // Pure SLH-DSA with an empty context, deterministic and hedged.
    #expect(key.signature(for: message, randomizer: nil).hex == v.slhDsa.deterministicSignature)
    #expect(key.signature(for: message, randomizer: Data(hex: v.slhDsa.randomizer)).hex == v.slhDsa.hedgedSignature)
  }

  @Test func slhDsaSignaturesAreHedged() throws {
    let v = try KeyVectors.load()
    let key = try SLHDSAKey(seeds: Data(hex: v.slhDsa.seed))
    let message = Data(hex: v.message)
    let one = try key.signature(for: message, reason: "test")
    let two = try key.signature(for: message, reason: "test")
    #expect(one.count == 7856)
    #expect(one != two)
    #expect(one.hex != v.slhDsa.deterministicSignature)
  }

  @Test func anEd25519KeyIsItsRaw32BytesAndSignsIn64() throws {
    let v = try KeyVectors.load()
    let key = try Ed25519Key(seed: Data(hex: v.ed25519.seed))
    #expect(key.publicKey.algorithm == .ed25519)
    #expect(key.publicKey.raw.hex == v.ed25519.publicKey)
    let message = Data(hex: v.message)
    let signature = try key.signature(for: message, reason: "test")
    #expect(signature.count == 64)
    let verifier = try Curve25519.Signing.PublicKey(rawRepresentation: Data(hex: v.ed25519.publicKey))
    #expect(verifier.isValidSignature(signature, for: message))
  }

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
      try SLHDSAKey(seeds: Data(hex: v.slhDsa.seed)).publicKey.fingerprint
        == "sha256:9d5b69aa74c4939468bae5108568a4d0926f2532c96b0742eda0a7eff4c99c3e")
    #expect(
      try Ed25519Key(seed: Data(hex: v.ed25519.seed)).publicKey.fingerprint
        == "sha256:fe812c12f3ab4ce6ac5db69ac352f906cb1b11ef43fb33e252ef7ff552263889")
    let p256 = MemoryKey(try P256.Signing.PrivateKey(rawRepresentation: Data(hex: v.p256.privateKey)))
    #expect(
      P256DeviceKey(p256).publicKey.fingerprint
        == "sha256:d8c6b0c7044fabbbfe6c30529fdea262f35a66bb454cd3235353f1dd3b5a4931")
  }
}

