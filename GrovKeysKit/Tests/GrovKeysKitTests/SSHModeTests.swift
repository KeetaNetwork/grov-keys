// SSH is a choice in Grov Keys, kept for git repositories hosted elsewhere; grov's own
// repositories never use it. It is off on a new setup, stays on for a Mac whose git already signs
// through Grov Keys (so an update breaks nobody), and the person's own choice wins either way.
import Foundation
import GrovKeysKit
import Testing

@Suite(.serialized) struct SSHModeTests {
  struct Home {
    let dir: String
    let key = MemoryKey()
    var env: [String: String] { ["HOME": dir, "GIT_CONFIG_GLOBAL": dir + "/gitconfig", "GIT_CONFIG_NOSYSTEM": "1"] }
    var folder: String { GrovKeysPaths.folder(home: dir) }
    var publicKey: SSHPublicKey { try! SSHPublicKey(p256: key.publicKey) }
    var mode: SSHMode { SSHMode(folder: folder, git: GitSigning(environment: env)) }

    init() throws {
      dir = try shortTemporaryFolder()
      FileManager.default.createFile(atPath: dir + "/gitconfig", contents: Data())
    }
    func close() { try? FileManager.default.removeItem(atPath: dir) }
    func signGitThroughGrovKeys() throws {
      try GitSigning(environment: env).setUp(
        publicKey: publicKey, socket: GrovKeysPaths.socket(home: dir), folder: folder, replace: false)
    }
  }

  @Test func sshIsOffOnANewSetup() throws {
    let h = try Home()
    defer { h.close() }
    #expect(try h.mode.isOn(publicKey: h.publicKey) == false)
  }

  @Test func aMacWhoseGitSignsThroughGrovKeysKeepsSSH() throws {
    let h = try Home()
    defer { h.close() }
    try h.signGitThroughGrovKeys()
    #expect(try h.mode.isOn(publicKey: h.publicKey) == true)
  }

  @Test func thePersonsChoiceWins() throws {
    let h = try Home()
    defer { h.close() }
    try h.signGitThroughGrovKeys()
    try h.mode.choose(false)
    #expect(try h.mode.isOn(publicKey: h.publicKey) == false)
    try h.mode.choose(true)
    #expect(try h.mode.isOn(publicKey: nil) == true)
  }
}
