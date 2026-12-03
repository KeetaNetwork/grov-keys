// One socket, whichever app runs serves it (spec 141 CG-171): the
// standalone app and Workspace for Mac can be installed together, the second stands by while the
// first answers, and takes over within a few seconds once the first quits.
import Foundation
import GrovKeysKit
import Testing

@Suite(.serialized) struct SocketHandOverTests {
  private func listed(_ path: String) throws -> String {
    try run(["ssh-add", "-L"], environment: ["SSH_AUTH_SOCK": path]).out
  }

  @Test func theSecondGrovKeysStandsByWhileTheFirstAnswersAndTakesOverWhenItQuits() throws {
    let dir = try shortTemporaryFolder()
    defer { try? FileManager.default.removeItem(atPath: dir) }
    let path = dir + "/agent.sock"
    let firstKey = MemoryKey()
    let first = GrovKeysSocket(path: path, agent: SSHAgent(keys: { [firstKey] }))
    let key = MemoryKey()
    let second = GrovKeysSocket(path: path, agent: SSHAgent(keys: { [key] }))
    defer { first.stop(); second.stop() }

    #expect(try first.start() == .serving)
    let firstLine = try listed(path)
    #expect(try second.start() == .standingBy)
    #expect(try listed(path) == firstLine, "the second must not replace the first's socket")

    second.watch(every: 0.2)
    first.stop()
    #expect(eventually(within: 3) { second.state == .serving })
    #expect(try listed(path).hasPrefix(try SSHPublicKey(p256: key.publicKey).line))
  }

  @Test func aSocketLeftBehindWithNothingServingItIsReplaced() throws {
    let dir = try shortTemporaryFolder()
    defer { try? FileManager.default.removeItem(atPath: dir) }
    let path = dir + "/agent.sock"
    try leaveSocketBehind(at: path)  // as an app that crashed does
    #expect(FileManager.default.fileExists(atPath: path))

    let next = GrovKeysSocket(path: path, agent: SSHAgent(keys: { [MemoryKey()] }))
    defer { next.stop() }
    #expect(try next.start() == .serving)
    #expect(try listed(path).hasPrefix("ecdsa-sha2-nistp256 "))
  }

  @Test func quittingReleasesTheSocket() throws {
    let dir = try shortTemporaryFolder()
    defer { try? FileManager.default.removeItem(atPath: dir) }
    let path = dir + "/agent.sock"
    let s = GrovKeysSocket(path: path, agent: SSHAgent(keys: { [MemoryKey()] }))
    try s.start()
    s.stop()
    #expect(!FileManager.default.fileExists(atPath: path))
    #expect(!GrovKeysSocket.answers(at: path))
  }

  @Test func theFolderIsMadeAndOnlyItsOwnerCanReachTheSocket() throws {
    let dir = try shortTemporaryFolder()
    defer { try? FileManager.default.removeItem(atPath: dir) }
    let path = dir + "/GrovKeys/agent.sock"
    let s = GrovKeysSocket(path: path, agent: SSHAgent(keys: { [MemoryKey()] }))
    defer { s.stop() }
    try s.start()
    let attrs = try FileManager.default.attributesOfItem(atPath: dir + "/GrovKeys")
    #expect((attrs[.posixPermissions] as? Int ?? 0) & 0o077 == 0)
  }

  @Test func keetaAgentsOldPathLeadsToTheSocket() throws {
    let dir = try shortTemporaryFolder()
    defer { try? FileManager.default.removeItem(atPath: dir) }
    let home = dir
    let path = GrovKeysPaths.socket(home: home)
    let legacy = GrovKeysPaths.keetaAgentSocket(home: home)
    #expect(path == home + "/Library/GrovKeys/agent.sock")
    #expect(legacy == home + "/Library/KeetaAgent/Data/socket.ssh")

    let key = MemoryKey()
    let s = GrovKeysSocket(path: path, agent: SSHAgent(keys: { [key] }))
    defer { s.stop() }
    try s.start()
    try s.link(from: legacy)
    #expect(try listed(legacy) == listed(path))
    try s.link(from: legacy)  // again: nothing changes, nothing fails
    #expect(try listed(legacy) == listed(path))
  }

  @Test func anOldKeetaAgentStillServingItsPathIsLeftAlone() throws {
    let dir = try shortTemporaryFolder()
    defer { try? FileManager.default.removeItem(atPath: dir) }
    let legacy = GrovKeysPaths.keetaAgentSocket(home: dir)
    let oldKey = MemoryKey()
    let old = GrovKeysSocket(path: legacy, agent: SSHAgent(keys: { [oldKey] }))
    defer { old.stop() }
    try old.start()
    let oldLine = try listed(legacy)

    let s = GrovKeysSocket(path: GrovKeysPaths.socket(home: dir), agent: SSHAgent(keys: { [MemoryKey()] }))
    defer { s.stop() }
    try s.start()
    try s.link(from: legacy)
    #expect(try listed(legacy) == oldLine)
  }
}
