import Foundation
import GrovKeysKit

class Dependencies {
    static let all = Dependencies()
    
    private(set) lazy var keetaAgent = KeetaAgent(secureEnclave: secureEnclave, slhDsa: slhDsa, storage: storage)
    /// Keeta Agent's keychain group is this app's default one, so no group is named.
    private(set) lazy var secureEnclave = SecureEnclaveKeyStore(accessGroup: nil)
    /// The SLH-DSA keys grov signs in with, in the same keychain group.
    private(set) lazy var slhDsa = KeychainSLHDSAKeyStore(accessGroup: nil)
    private(set) lazy var storage = Storage(prefix: serialNumber())
    // TODO: remove with next major version bump
    private lazy var legacyStorage = Storage()

    func setup() {
        Task {
            migrate(from: legacyStorage, to: storage)
            
            try await keetaAgent.setup()
        }
    }
    
    func migrate(from legacyStorage: Storage, to newStorage: Storage) {
        if let agentUser = legacyStorage.agentUser, newStorage.agentUser == nil {
            newStorage.agentUser = agentUser
        }
        if let gpgKey = legacyStorage.gpgKey, newStorage.gpgKey == nil {
            newStorage.gpgKey = gpgKey
        }
        if let sshKey = legacyStorage.sshKey, newStorage.sshKey == nil {
            newStorage.sshKey = sshKey
        }
    }
}
