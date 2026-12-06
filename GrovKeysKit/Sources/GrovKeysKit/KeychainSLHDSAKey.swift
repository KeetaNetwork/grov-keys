#if os(macOS)
  import Foundation
  import LocalAuthentication
  import Security

  /// The device's SLH-DSA keys, kept in the keychain behind Touch ID or the login password: the
  /// Secure Enclave holds only P-256 keys, so the SLH-DSA secret key (64 bytes) is a keychain item
  /// that only this device reads (`…ThisDeviceOnly`, never synced to iCloud), and the app signs with
  /// it in memory after the person says yes. Listing the keys reads only their public halves and
  /// asks nothing.
  public final class KeychainSLHDSAKeyStore: @unchecked Sendable {
    /// The keychain service the keys are kept under.
    public static let service = "com.keeta.agent.slh-dsa"

    private let accessGroup: String?

    /// - Parameter accessGroup: As `SecureEnclaveKeyStore`'s: nil for the standalone app, Keeta
    ///   Agent's group for Workspace for Mac, so both find the same key.
    public init(accessGroup: String?) {
      self.accessGroup = accessGroup
    }

    private func base() -> [CFString: Any] {
      var query: [CFString: Any] = [
        kSecClass: kSecClassGenericPassword,
        kSecAttrService: Self.service,
        kSecUseDataProtectionKeychain: true,
      ]
      if let accessGroup { query[kSecAttrAccessGroup] = accessGroup }
      return query
    }

    /// The SLH-DSA keys, oldest first.
    public func keys() -> [KeychainSLHDSAKey] {
      var query = base()
      query[kSecReturnAttributes] = true
      query[kSecMatchLimit] = kSecMatchLimitAll
      // Attributes only: listing never asks for Touch ID.
      let quiet = LAContext()
      quiet.interactionNotAllowed = true
      query[kSecUseAuthenticationContext] = quiet
      var found: CFTypeRef?
      guard SecItemCopyMatching(query as CFDictionary, &found) == errSecSuccess,
        let items = found as? [[CFString: Any]]
      else { return [] }
      return items.sorted { ($0[kSecAttrCreationDate] as? Date ?? .distantPast) < ($1[kSecAttrCreationDate] as? Date ?? .distantPast) }
        .compactMap { item in
          guard let raw = item[kSecAttrGeneric] as? Data, raw.count == 32, let account = item[kSecAttrAccount] as? String
          else { return nil }
          return KeychainSLHDSAKey(
            publicKey: GrovPublicKey(algorithm: .slhDsaSha2_128s, raw: raw), account: account, store: self)
        }
    }

    /// Makes a key and keeps it; signing with it asks for Touch ID or the login password.
    public func makeKey(named name: String) throws -> KeychainSLHDSAKey {
      let key = SLHDSAKey.generate()
      var error: Unmanaged<CFError>?
      guard
        let access = SecAccessControlCreateWithFlags(
          kCFAllocatorDefault, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .userPresence, &error)
      else { throw error!.takeRetainedValue() as Error }
      var item = base()
      item[kSecAttrAccount] = key.publicKey.fingerprint
      item[kSecAttrLabel] = name
      item[kSecAttrGeneric] = key.publicKey.raw
      item[kSecAttrAccessControl] = access
      item[kSecValueData] = key.secretKey
      let status = SecItemAdd(item as CFDictionary, nil)
      guard status == errSecSuccess else { throw GrovKeysError.system("SecItemAdd", status) }
      return KeychainSLHDSAKey(publicKey: key.publicKey, account: key.publicKey.fingerprint, store: self)
    }

    fileprivate func secretKey(account: String, context: LAContext) throws -> Data {
      var query = base()
      query[kSecAttrAccount] = account
      query[kSecReturnData] = true
      query[kSecMatchLimit] = kSecMatchLimitOne
      query[kSecUseAuthenticationContext] = context
      var found: CFTypeRef?
      let status = SecItemCopyMatching(query as CFDictionary, &found)
      guard status == errSecSuccess, let data = found as? Data else {
        throw GrovKeysError.system("SecItemCopyMatching", status)
      }
      return data
    }
  }

  /// One SLH-DSA key in the keychain. Signing asks for Touch ID, and a second request within a few
  /// seconds reuses the same approval, as the Secure Enclave key does.
  public final class KeychainSLHDSAKey: GrovSigningKey, @unchecked Sendable {
    public let publicKey: GrovPublicKey
    private let account: String
    private let store: KeychainSLHDSAKeyStore
    private let lock = NSLock()
    private var approval: (context: LAContext, until: UInt64)?

    fileprivate init(publicKey: GrovPublicKey, account: String, store: KeychainSLHDSAKeyStore) {
      self.publicKey = publicKey
      self.account = account
      self.store = store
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
      let secret: Data
      do {
        secret = try store.secretKey(account: account, context: context)
      } catch {
        approval = nil
        throw error
      }
      let key = try SLHDSAKey(secretKey: secret)
      guard key.publicKey == publicKey else { throw GrovKeyError.badKey(.slhDsaSha2_128s) }
      return try key.signature(for: message, reason: reason)
    }
  }
#endif
