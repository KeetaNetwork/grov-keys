import Crypto
import Foundation

/// The signature algorithms Grov Keys signs grov sign-ins with, by the names grov hosts use. Every
/// key stays in the Secure Enclave, never in the keychain or a file.
public enum GrovKeyAlgorithm: String, Sendable, Codable, CaseIterable {
  /// FIPS 204 ML-DSA-65, pure, empty context: the Secure Enclave's post-quantum key on macOS 26
  /// and later. A 1,952-byte public key and a 3,309-byte signature.
  case mlDsa65 = "ml-dsa-65"
  /// ECDSA P-256 over the message's SHA-256: the Secure Enclave's key on any Mac, the X9.63
  /// uncompressed public key (65 bytes) and a fixed-width r‖s signature (64 bytes).
  case p256 = "p256"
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
