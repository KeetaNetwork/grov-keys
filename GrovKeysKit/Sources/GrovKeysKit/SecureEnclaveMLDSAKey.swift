#if os(macOS) && compiler(>=6.2)
  import CryptoKit
  import Foundation
  import LocalAuthentication
  import Security

  /// The device's ML-DSA-65 keys in the Secure Enclave (macOS 26 and later). The key never leaves
  /// the Secure Enclave: what is kept, in `ml-dsa-65.key` in the app's folder, is the Secure
  /// Enclave's own encrypted reference to it, which only this Mac's Secure Enclave can use, and
  /// only after Touch ID or the login password. Workspace for Mac reads the same folder, so both
  /// apps sign with the same key.
  @available(macOS 26, *)
  public final class SecureEnclaveMLDSAKeyStore: @unchecked Sendable {
    public let folder: String
    private var file: String { folder + "/ml-dsa-65.key" }

    public init(folder: String = GrovKeysPaths.folder()) {
      self.folder = folder
    }

    /// The key, when one was made on this Mac.
    public func keys() -> [SecureEnclaveMLDSAKey] {
      guard let reference = FileManager.default.contents(atPath: file),
        let key = try? SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: reference)
      else { return [] }
      return [SecureEnclaveMLDSAKey(reference: reference, publicKey: key.publicKey.rawRepresentation)]
    }

    /// Makes the key in the Secure Enclave and keeps its reference. Signing with it asks for Touch
    /// ID or the login password.
    public func makeKey() throws -> SecureEnclaveMLDSAKey {
      var error: Unmanaged<CFError>?
      guard
        let access = SecAccessControlCreateWithFlags(
          kCFAllocatorDefault, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .userPresence], &error)
      else { throw error!.takeRetainedValue() as Error }
      let key = try SecureEnclave.MLDSA65.PrivateKey(accessControl: access)
      try FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: true)
      try key.dataRepresentation.write(to: URL(fileURLWithPath: file), options: [.atomic])
      chmod(file, 0o600)
      return SecureEnclaveMLDSAKey(reference: key.dataRepresentation, publicKey: key.publicKey.rawRepresentation)
    }
  }

  /// The Secure Enclave's ML-DSA-65 key. Signing asks for Touch ID, and a second request within a
  /// few seconds reuses the same approval, as the P-256 key does.
  @available(macOS 26, *)
  public final class SecureEnclaveMLDSAKey: GrovSigningKey, @unchecked Sendable {
    public let publicKey: GrovPublicKey
    private let reference: Data
    private let lock = NSLock()
    private var approval: (context: LAContext, until: UInt64)?

    init(reference: Data, publicKey: Data) {
      self.reference = reference
      self.publicKey = GrovPublicKey(algorithm: .mlDsa65, raw: publicKey)
    }

    public func signature(for message: Data, reason: String) throws -> Data {
      lock.lock()
      defer { lock.unlock() }
      let now = clock_gettime_nsec_np(CLOCK_MONOTONIC)
      let context: LAContext
      if let approval, approval.until > now {
        context = approval.context
      } else {
        context = LAContext()
        context.localizedCancelTitle = "Deny"
        context.touchIDAuthenticationAllowableReuseDuration = 3
        approval = (context, now + UInt64(SecureEnclaveKey.reuse * 1_000_000_000))
      }
      context.localizedReason = reason
      do {
        let key = try SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: reference, authenticationContext: context)
        return try key.signature(for: message)
      } catch {
        approval = nil
        throw error
      }
    }
  }
#endif
