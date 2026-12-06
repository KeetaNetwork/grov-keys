import Crypto
import Foundation

/// The signature algorithms Grov Keys signs grov sign-ins with, by the names grov's hosts use.
/// Post-quantum first: SLH-DSA, whose security rests on SHA-256 alone. P-256 (the Secure Enclave's)
/// and Ed25519 are for hardware and WebCrypto that can't hold an SLH-DSA key.
///
/// ML-DSA-65 (FIPS 204, `ml-dsa-65`) has its name kept for later and is not offered: grov's own
/// signatures are hash-based for now.
public enum GrovKeyAlgorithm: String, Sendable, Codable, CaseIterable {
  /// FIPS 205, pure mode, empty context: a 32-byte public key and a 7,856-byte signature.
  case slhDsaSha2_128s = "slh-dsa-sha2-128s"
  /// ECDSA P-256 over the message's SHA-256: the X9.63 uncompressed public key (65 bytes) and a
  /// fixed-width r‖s signature (64 bytes).
  case p256 = "p256"
  /// A raw 32-byte public key and a 64-byte signature.
  case ed25519 = "ed25519"
}

/// A public key and its fingerprint, `sha256:` and the lowercase hex of SHA-256 over the raw public
/// key's bytes.
public struct GrovPublicKey: Sendable, Equatable, Hashable {
  public let algorithm: GrovKeyAlgorithm
  public let raw: Data

  public init(algorithm: GrovKeyAlgorithm, raw: Data) {
    self.algorithm = algorithm
    self.raw = raw
  }

  public var fingerprint: String {
    "sha256:" + SHA256.hash(data: raw).map { String(format: "%02x", $0) }.joined()
  }
}

/// A key that signs grov sign-ins: the whole message, never a digest handed in.
public protocol GrovSigningKey: Sendable {
  var publicKey: GrovPublicKey { get }
  /// The signature over `message`. `reason` finishes the sentence a Touch ID prompt shows
  /// ("… to sign in to grov.sh").
  func signature(for message: Data, reason: String) throws -> Data
}

public enum GrovKeyError: Error, Equatable, CustomStringConvertible {
  /// Key bytes of the wrong length for their algorithm.
  case badKey(GrovKeyAlgorithm)

  public var description: String {
    switch self {
    case .badKey(let algorithm): "That isn't a \(algorithm.rawValue) key."
    }
  }
}

/// An SLH-DSA-SHA2-128s key held in memory, for machines with no Secure Enclave. Grov Keys on a Mac
/// never keeps one: its keys stay in the Secure Enclave, which can't hold SLH-DSA. Signatures are
/// hedged: each one draws 16 fresh random bytes.
public struct SLHDSAKey: GrovSigningKey {
  /// SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root (64 bytes), FIPS 205's secret key.
  public let secretKey: Data
  public let publicKey: GrovPublicKey

  /// A new key from the system's random source.
  public static func generate() -> SLHDSAKey {
    var rng = SystemRandomNumberGenerator()
    let seeds = Data((0..<(3 * SLHDSA.n)).map { _ in UInt8.random(in: .min ... .max, using: &rng) })
    return try! SLHDSAKey(seeds: seeds)
  }

  /// The key slh_keygen_internal makes from SK.seed ‖ SK.prf ‖ PK.seed (48 bytes).
  public init(seeds: Data) throws {
    guard seeds.count == 3 * SLHDSA.n else { throw GrovKeyError.badKey(.slhDsaSha2_128s) }
    let s = [UInt8](seeds)
    let (sk, pk) = SLHDSA.keyPair(
      skSeed: Array(s[0..<16]), skPrf: Array(s[16..<32]), pkSeed: Array(s[32..<48]))
    secretKey = Data(sk)
    publicKey = GrovPublicKey(algorithm: .slhDsaSha2_128s, raw: Data(pk))
  }

  /// The key a secret key kept earlier holds. Its PK.root is worked out again, so a secret key
  /// that was damaged is refused instead of signing for a public key nobody has.
  public init(secretKey: Data) throws {
    guard secretKey.count == SLHDSA.secretKeyBytes else { throw GrovKeyError.badKey(.slhDsaSha2_128s) }
    try self.init(seeds: secretKey.prefix(3 * SLHDSA.n))
    guard self.secretKey == secretKey else { throw GrovKeyError.badKey(.slhDsaSha2_128s) }
  }

  public func signature(for message: Data, reason: String) throws -> Data {
    var rng = SystemRandomNumberGenerator()
    return signature(for: message, randomizer: Data((0..<SLHDSA.n).map { _ in UInt8.random(in: .min ... .max, using: &rng) }))
  }

  /// FIPS 205's signature with `randomizer` as opt_rand (16 bytes), or the deterministic one with nil.
  public func signature(for message: Data, randomizer: Data?) -> Data {
    Data(SLHDSA.sign([UInt8](message), secretKey: [UInt8](secretKey), randomizer: randomizer.map { [UInt8]($0) }))
  }
}

/// An Ed25519 key held in memory.
public struct Ed25519Key: GrovSigningKey {
  private let key: Curve25519.Signing.PrivateKey
  public var publicKey: GrovPublicKey { GrovPublicKey(algorithm: .ed25519, raw: key.publicKey.rawRepresentation) }
  /// The 32-byte seed RFC 8032 makes the key from.
  public var seed: Data { key.rawRepresentation }

  public static func generate() -> Ed25519Key { Ed25519Key(key: .init()) }

  public init(seed: Data) throws {
    guard seed.count == 32 else { throw GrovKeyError.badKey(.ed25519) }
    key = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
  }

  private init(key: Curve25519.Signing.PrivateKey) { self.key = key }

  public func signature(for message: Data, reason: String) throws -> Data {
    try key.signature(for: message)
  }
}

/// A P-256 device key, the Secure Enclave's on a Mac, signing the message's SHA-256.
public struct P256DeviceKey: GrovSigningKey {
  public let device: any DeviceKey
  public init(_ device: any DeviceKey) { self.device = device }

  public var publicKey: GrovPublicKey { GrovPublicKey(algorithm: .p256, raw: device.publicKey) }

  public func signature(for message: Data, reason: String) throws -> Data {
    let raw = try device.signature(forDigest: Data(SHA256.hash(data: message)), reason: reason)
    guard raw.count == 64 else { throw GrovKeysError.badSignature }
    return raw
  }
}
