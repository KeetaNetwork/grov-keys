import AppKit
import Foundation
import OSLog
import GrovKeysKit

#if DEBUG
let agentDirectory = "/.keeta_agent_debug"
let configPath = NSHomeDirectory() + agentDirectory
#else
let agentDirectory = "/.keeta_agent"
let configPath = NSHomeDirectory() + agentDirectory
#endif
/// The socket git, SSH and the GnuPG bridge reach Grov Keys on while SSH is on, served by whichever
/// app runs: this app or Workspace for Mac.
let socketPath = GrovKeysPaths.socket()

/// Grov Keys: the device's Secure Enclave key, served to grov on `keys.sock` with no SSH; keys
/// never leave the Secure Enclave. SSH is a choice, for git repositories hosted
/// elsewhere: the Secure Enclave key as an SSH agent, git signing in SSH's format and, for setups
/// made before, GPG through the bundled GnuPG.
final class KeetaAgent: ObservableObject {
    
    @Published private(set) var gpgKey: GPGKey?
    @Published private(set) var sshKey: SSHKey?
    /// Whether Workspace has this Mac's key as the person's device.
    @Published private(set) var workspaceConnected = false
    /// Whether this app serves the socket, or stands by while another app (Workspace for Mac) does.
    @Published private(set) var socketState: GrovKeysSocket.State = .stopped
    /// Why the last Connect Workspace didn't connect, until the person has read it.
    @Published var connectRefusal: String?
    /// The Secure Enclave key grov signs in with, once made.
    @Published private(set) var grovKey: GrovPublicKey?
    /// Whether SSH is on, for git repositories hosted elsewhere. grov's repositories never use it.
    @Published private(set) var sshOn = false
    /// Whether a sign request is waiting on this Mac's key (Touch ID), for the menu bar.
    @Published private(set) var keyWaiting = false
    /// Sign requests waiting on the key now; more than one connection can ask at once.
    private var requestsWaiting = 0
    /// The connection to Workspace this app started, whose links back it is waiting for.
    private var connecting: WorkspaceConnect?
    
    let secureEnclave: SecureEnclaveKeyStore
    let storage: Storage
    private var sshMode: SSHMode { SSHMode(folder: GrovKeysPaths.folder()) }
    let logger = Logger()
    
    private(set) lazy var socket: GrovKeysSocket = {
        let store = secureEnclave
        let agent = SSHAgent(
            keys: { store.keys() as [any DeviceKey] },
            processName: { SigningRequestTracer.processName(pid: $0) },
            waiting: { [weak self] in self?.signRequest(waiting: $0) })
        return GrovKeysSocket(path: socketPath, agent: agent)
    }()

    /// Grov Keys' own socket: grov asks here for the keys and for sign-in signatures, over no SSH.
    private(set) lazy var keysSocket: GrovKeysSocket = {
        let enclave = secureEnclave
        let service = GrovKeysService(
            keys: { Self.postQuantumKeys() + enclave.keys().map { P256DeviceKey($0) } },
            waiting: { [weak self] in self?.signRequest(waiting: $0) })
        return GrovKeysSocket(path: GrovKeysPaths.keysSocket(), responder: service)
    }()
    
    init(secureEnclave: SecureEnclaveKeyStore, storage: Storage) {
        self.secureEnclave = secureEnclave
        self.storage = storage
    }

    /// A sign request went to a key (Touch ID may ask), or the key answered.
    private func signRequest(waiting: Bool) {
        DispatchQueue.main.async {
            self.requestsWaiting = max(0, self.requestsWaiting + (waiting ? 1 : -1))
            self.keyWaiting = self.requestsWaiting > 0
        }
    }
    
    func setup() async throws {
        try createDirectories()
        
        // Link the bundled GnuPG first: the key check below runs its gpg-connect-agent.
        try await createSymlinks()
        
        await MainActor.run { gpgKey = storage.gpgKey }
        await checkIfGPGKeyExists()
        
        await MainActor.run { sshKey = storage.sshKey }
        
        await MainActor.run { workspaceConnected = storage.workspaceDevice != nil }

        serveKeysSocket()
        if secureEnclave.keys().first != nil { makePostQuantumKeyIfNeeded() }
        await MainActor.run { grovKey = currentGrovKey() }

        let on = (try? sshMode.isOn(publicKey: devicePublicKey())) ?? false
        await MainActor.run { sshOn = on }
        if on {
            serveSocket()
            moveGitSigningIn()
        }

        await saveGPGIdentityIfNeeded()

        addAsLaunchItem()
    }

    /// Git may sign with this Mac's key through files an earlier version kept elsewhere; it then
    /// moves onto this app's folder. Any other setup is left as it is.
    private func moveGitSigningIn() {
        guard let key = secureEnclave.keys().first, let publicKey = try? SSHPublicKey(p256: key.publicKey) else { return }
        do {
            let outcome = try GitSigning().moveIn(publicKey: publicKey, socket: socketPath, folder: GrovKeysPaths.folder())
            logger.log("Git signing on start: \(String(describing: outcome))")
        } catch {
            logger.log("Couldn't move git signing in. Error: \(error.localizedDescription)")
        }
    }
    
    /// Releases the sockets, so an app standing by takes over.
    func stop() {
        socket.stop()
        keysSocket.stop()
    }

    /// Turns SSH on or off, for git repositories hosted elsewhere. On: the SSH agent and git signing
    /// in SSH's format (unless git signs with another key). Off: neither, so nothing on this Mac
    /// speaks SSH for Grov Keys.
    func setSSH(_ on: Bool) {
        do {
            try sshMode.choose(on)
        } catch {
            logger.log("Couldn't keep the SSH choice. Error: \(error.localizedDescription)")
        }
        sshOn = on
        let publicKey = devicePublicKey()
        if on {
            serveSocket()
            guard let publicKey else { return }
            do {
                let outcome = try GitSigning().setUp(publicKey: publicKey, socket: socketPath, folder: GrovKeysPaths.folder(), replace: false)
                logger.log("Git signing: \(String(describing: outcome))")
            } catch {
                logger.log("Couldn't set up git signing. Error: \(error.localizedDescription)")
            }
        } else {
            socket.stop()
            guard let publicKey else { return }
            do {
                try GitSigning().stop(publicKey: publicKey)
            } catch {
                logger.log("Couldn't stop git signing. Error: \(error.localizedDescription)")
            }
        }
    }

    /// The Secure Enclave key's SSH public key, nil until it is made.
    private func devicePublicKey() -> SSHPublicKey? {
        secureEnclave.keys().first.flatMap { try? SSHPublicKey(p256: $0.publicKey) }
    }
    
    func createNewKey(for name: String, email: String) async -> String? {
        if name.isEmpty {
           return "Please enter a name."
        }
        
        if !isValidEmail(email) {
            return "Please enter a valid email."
        }
        
        do {
            try writeGPGConfigs()
            
            try createUser(with: name, email: email)
            
            guard let key = secureEnclave.keys().first(where: { $0.name == name }) else {
                return "Failed to create ECDSA key pair!"
            }

            makePostQuantumKeyIfNeeded()
            let grovKey = currentGrovKey() ?? P256DeviceKey(key).publicKey
            DispatchQueue.main.async { self.grovKey = grovKey }
            
            if let existingGPGKey = gpgKey, existingGPGKey.email == email {
                loadSSHKeyIfNeeded(for: key)
                
                logger.log("GPG creation skipped, key with email '\(email)' already exists.")
                return nil
            }
            
            /// Create GPG key. Git signs in SSH's format on a new setup, so GnuPG doesn't sign commits.
            let gpgKey = try await GPGUtil.createGpgKey(fullName: name, email: email, signCommits: false)
            storage.gpgKey = gpgKey
            DispatchQueue.main.async { self.gpgKey = gpgKey }
            
            /// Create SSH key
            loadSSHKeyIfNeeded(for: key)
            
            /// With SSH on, git signs through Grov Keys in SSH's format, unless it already signs with
            /// another key. grov's repositories don't need it: grov signs what lands.
            if sshOn {
                let outcome = try GitSigning().setUp(
                    publicKey: try SSHPublicKey(p256: key.publicKey),
                    socket: socketPath,
                    folder: GrovKeysPaths.folder(),
                    replace: false
                )
                logger.log("Git signing: \(String(describing: outcome))")
            }
            
            await saveGPGIdentityIfNeeded()
            
            return nil
        } catch let error {
            return error.localizedDescription
        }
    }
    
    /// Starts Connect Workspace: the page to open in the browser, where the person, signed in to
    /// Workspace, says yes. Nil until the key is made.
    func startConnect() -> URL? {
        guard let line = sshKey?.value else { return nil }
        let connect = WorkspaceConnect(publicKey: line, title: "Grov Keys " + (serialNumber() ?? "Mac"))
        connecting = connect
        return connect.url
    }
    
    /// A `grov-keys://` link from Workspace's page: sign its challenge, or hear how it ended.
    func didReceive(url: URL) {
        guard let connect = connecting, let step = connect.step(of: url) else {
            logger.log("Ignored a link that isn't this app's connection to Workspace.")
            return
        }
        switch step {
        case .sign(let challenge):
            guard let key = secureEnclave.keys().first(where: { (try? SSHPublicKey(p256: $0.publicKey).line) == connect.publicKey }) else {
                connecting = nil
                connectRefusal = "Grov Keys couldn’t find this Mac’s key. Press Connect Workspace again."
                return
            }
            // Touch ID asks before the key signs, so the signing waits off the main thread.
            Task.detached {
                do {
                    let page = try connect.answer(challenge, with: key)
                    await MainActor.run { _ = NSWorkspace.shared.open(page) }
                } catch {
                    await MainActor.run {
                        self.connecting = nil
                        self.connectRefusal = "Grov Keys didn’t sign, so Workspace isn’t connected. Press Connect Workspace again."
                    }
                }
            }
        case .connected:
            connecting = nil
            storage.workspaceDevice = WorkspaceDevice(connectedAt: Date())
            workspaceConnected = true
        case .refused(let words):
            connecting = nil
            connectRefusal = words
        }
    }
    
    // MARK: Helper

    /// The Secure Enclave's ML-DSA-65 key, on macOS 26 and later once made.
    private static func postQuantumKeys() -> [any GrovSigningKey] {
        #if compiler(>=6.2)
        if #available(macOS 26, *) { return SecureEnclaveMLDSAKeyStore().keys() }
        #endif
        return []
    }

    /// Makes the Secure Enclave's ML-DSA-65 key on macOS 26 and later, when there is none yet.
    /// Making it asks nothing; signing with it asks for Touch ID.
    private func makePostQuantumKeyIfNeeded() {
        #if compiler(>=6.2)
        if #available(macOS 26, *) {
            let store = SecureEnclaveMLDSAKeyStore()
            guard store.keys().isEmpty else { return }
            do {
                _ = try store.makeKey()
            } catch {
                logger.log("Couldn't make the ML-DSA-65 key. Error: \(error.localizedDescription)")
            }
        }
        #endif
    }

    /// The key grov signs in with first: ML-DSA-65 where there is one, else the P-256 key.
    private func currentGrovKey() -> GrovPublicKey? {
        Self.postQuantumKeys().first?.publicKey ?? secureEnclave.keys().first.map { P256DeviceKey($0).publicKey }
    }

    /// Serves `keys.sock`, or stands by while Grov's desktop app serves it.
    private func serveKeysSocket() {
        do {
            try keysSocket.start()
        } catch {
            logger.log("Couldn't serve the keys socket. Error: \(error.localizedDescription)")
        }
        keysSocket.watch(every: 2)
    }
    
    /// Serves the app's socket, or stands by while Workspace for Mac serves it and takes over when it
    /// quits; Keeta Agent's old socket path, and `$SSH_AUTH_SOCK` as Keeta Agent set it up, lead to it.
    private func serveSocket() {
        socket.onChange = { [weak self] state in
            DispatchQueue.main.async { self?.socketState = state }
        }
        do {
            try socket.start()
        } catch {
            logger.log("Couldn't serve the socket. Error: \(error.localizedDescription)")
        }
        socket.watch(every: 2)
        do {
            try socket.link(from: GrovKeysPaths.keetaAgentSocket())
        } catch {
            logger.log("Couldn't link Keeta Agent's socket path. Error: \(error.localizedDescription)")
        }
        Task {
            do {
                try await CommandExecutor.execute(.configureSocket(socketPath: socketPath))
            } catch {
                logger.log("Couldn't link SSH_AUTH_SOCK. Error: \(error.localizedDescription)")
            }
        }
    }
    
    /// Keeps the GPG identity's public half in the app's folder, for the OpenPGP signer that will
    /// replace GnuPG and must go on signing as the same identity.
    private func saveGPGIdentityIfNeeded() async {
        guard let gpgKey, (try? GPGIdentity.load(from: GrovKeysPaths.folder())) == nil else { return }
        do {
            let listing = try await CommandExecutor.execute(.listGPGKeysWithColons).value
            let identity = try GPGIdentity(listing: listing, keyID: gpgKey.id, armoredPublicKey: gpgKey.value)
            try identity.save(in: GrovKeysPaths.folder())
        } catch {
            logger.log("Couldn't save the GPG identity. Error: \(error.localizedDescription)")
        }
    }
    
    private func createDirectories() throws {
        let fileManager = FileManager.default
        
        if !fileManager.fileExists(atPath: configPath) {
            try fileManager.createDirectory(
                at: .init(fileURLWithPath: configPath),
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 448]
            )
        }
    }
    
    private func createSymlinks() async throws {
        do {
            try await GPGUtil.createSymlinks()
        } catch let error {
            logger.log("Couldn't create symlinks. Error: \(error.localizedDescription)")
            throw error
        }
    }
    
    private func writeGPGConfigs() throws {
        do {
            try GPGUtil.writeConfigs()
        } catch let error {
            logger.log("Couldn't write GPG configs. Error: \(error.localizedDescription)")
            throw error
        }
    }
    
    private func addAsLaunchItem() {
        #if DEBUG
        return
        #endif
        
        if !LaunchAtLogin.isEnabled {
            LaunchAtLogin.isEnabled = true
        }
    }
    
    private func createUser(with name: String, email: String, createKeyPair: Bool = true) throws {
        let newUser = AgentUser(fullName: name, email: email)
        
        if storage.agentUser != newUser {
            storage.agentUser = newUser
        }
        
        if createKeyPair, !secureEnclave.keys().contains(where: { $0.name == name }) {
            /// Create ECDSA key pair
            _ = try secureEnclave.makeKey(named: name)
        }
    }
    
    private func isValidEmail(_ email: String) -> Bool {
        guard !email.isEmpty else { return false }
        let emailRegEx = "[A-Z0-9a-z._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,64}"
        let emailPred = NSPredicate(format:"SELF MATCHES %@", emailRegEx)
        return emailPred.evaluate(with: email)
    }
    
    private func checkIfGPGKeyExists() async {
        // Attempt to restore GPG key
        if gpgKey == nil,
           let restoredKey = try? await GPGUtil.restoreLocalGpgKey(in: agentDirectory) {
            storage.gpgKey = restoredKey
            try! createUser(with: restoredKey.fullName, email: restoredKey.email, createKeyPair: false)
            await MainActor.run { gpgKey = restoredKey }
            return
        }
        
        if let keyId = gpgKey?.id {
            do {
                if try await GPGUtil.keyExists(for: keyId) == false {
                    storage.gpgKey = nil
                    
                    // @Published values consumed by the UI
                    DispatchQueue.main.async {
                        self.gpgKey = nil
                    }
                }
            } catch {}
        }
    }
    
    private func loadSSHKeyIfNeeded(for key: SecureEnclaveKey) {
        if sshKey == nil, let line = try? SSHPublicKey(p256: key.publicKey).line {
            let sshKey = SSHKey(value: line, isUploaded: false)
            storage.sshKey = sshKey
            DispatchQueue.main.async { self.sshKey = sshKey }
        }
    }
}
