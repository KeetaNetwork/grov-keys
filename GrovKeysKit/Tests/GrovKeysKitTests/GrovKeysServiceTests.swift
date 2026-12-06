// Grov Keys' own socket, `~/Library/GrovKeys/keys.sock`, where grov asks for its keys and for a
// signature on a sign-in, with no SSH on the way: each message is a 4-byte big-endian length and
// JSON. It signs only a `grov-auth-v1` payload, never other bytes a program hands it.
import Crypto
import Foundation
import GrovKeysKit
import Testing

/// A key that counts what it was asked to sign, around a real one.
final class CountingKey: GrovSigningKey, @unchecked Sendable {
  let inner: any GrovSigningKey
  private let lock = NSLock()
  private var _asked = 0
  var asked: Int { lock.withLock { _asked } }
  init(_ inner: any GrovSigningKey) { self.inner = inner }
  var publicKey: GrovPublicKey { inner.publicKey }
  func signature(for message: Data, reason: String) throws -> Data {
    lock.withLock { _asked += 1 }
    return try inner.signature(for: message, reason: reason)
  }
}

@Suite(.serialized) struct GrovKeysServiceTests {
  struct Served {
    let dir: String
    let socket: GrovKeysSocket
    let slh: CountingKey
    let ed: CountingKey
    var path: String { GrovKeysPaths.keysSocket(home: dir) }
    /// Made once: an SLH-DSA key takes a moment to make in a debug build.
    static let slhKey = try! SLHDSAKey(seeds: Data(hex: try! KeyVectors.load().slhDsa.seed))

    init() throws {
      dir = try shortTemporaryFolder()
      let slh = CountingKey(Self.slhKey)
      let ed = CountingKey(try Ed25519Key(seed: Data(hex: try KeyVectors.load().ed25519.seed)))
      self.slh = slh
      self.ed = ed
      socket = GrovKeysSocket(
        path: GrovKeysPaths.keysSocket(home: dir), responder: GrovKeysService(keys: { [slh, ed] }))
      #expect(try socket.start() == .serving)
    }
    func close() {
      socket.stop()
      try? FileManager.default.removeItem(atPath: dir)
    }
    func ask(_ request: [String: String]) throws -> [String: Any] {
      let reply = try exchange(path, try JSONSerialization.data(withJSONObject: request))
      return try JSONSerialization.jsonObject(with: reply) as! [String: Any]
    }
    func sign(_ payload: String, with key: GrovPublicKey) throws -> [String: Any] {
      try ask(["op": "sign", "fingerprint": key.fingerprint, "payload": Data(payload.utf8).base64EncodedString()])
    }
  }

  static let payload = "grov-auth-v1\nhost grov.sh\nrepository keeta/workspace"

  @Test func listsEachKeyByAlgorithmPublicKeyAndFingerprintPQCFirst() throws {
    let s = try Served()
    defer { s.close() }
    let keys = try s.ask(["op": "list"])["keys"] as? [[String: String]]
    #expect(
      keys == [
        [
          "algorithm": "slh-dsa-sha2-128s", "publicKey": s.slh.publicKey.raw.base64EncodedString(),
          "fingerprint": s.slh.publicKey.fingerprint,
        ],
        [
          "algorithm": "ed25519", "publicKey": s.ed.publicKey.raw.base64EncodedString(),
          "fingerprint": s.ed.publicKey.fingerprint,
        ],
      ])
  }

  @Test func signsAGrovAuthPayloadWithTheKeyItNames() throws {
    let s = try Served()
    defer { s.close() }
    let reply = try s.sign(Self.payload, with: s.ed.publicKey)
    let signature = try #require(Data(base64Encoded: reply["signature"] as? String ?? ""))
    let verifier = try Curve25519.Signing.PublicKey(rawRepresentation: s.ed.publicKey.raw)
    #expect(verifier.isValidSignature(signature, for: Data(Self.payload.utf8)))
    #expect(s.ed.asked == 1)
    #expect(s.slh.asked == 0)
  }

  @Test(arguments: [
    "git-sign-in@grov.sh grov.sh keeta/workspace tail",  // the SSH-era challenge
    "grov-auth-v1\nhost grov.sh\n",  // a trailing newline
    "grov-auth-v1\r\nhost grov.sh",  // CR LF
    "grov-auth-v1",  // nothing after the name
    "grov-auth-v2\nhost grov.sh",
    "SSHSIG\nhost grov.sh",
  ])
  func signsNothingButAGrovAuthPayload(_ payload: String) throws {
    let s = try Served()
    defer { s.close() }
    let reply = try s.sign(payload, with: s.ed.publicKey)
    #expect(reply["signature"] == nil)
    #expect(reply["error"] as? String == "not_grov_auth")
    #expect(s.ed.asked == 0)
  }

  @Test func refusesAKeyItDoesntHoldAndARequestItDoesntKnow() throws {
    let s = try Served()
    defer { s.close() }
    let other = try Ed25519Key(seed: Data(repeating: 1, count: 32)).publicKey
    #expect(try s.sign(Self.payload, with: other)["error"] as? String == "no_such_key")
    #expect(try s.ask(["op": "sign-anything"])["error"] as? String == "unknown_op")
    #expect(s.ed.asked + s.slh.asked == 0)
  }
}
