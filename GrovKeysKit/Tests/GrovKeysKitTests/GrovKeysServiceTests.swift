// Grov Keys' own socket, `~/Library/GrovKeys/keys.sock`, where grov asks for its keys and for a
// signature on a sign-in, with no SSH on the way: each message is a 4-byte big-endian length and
// JSON. It signs only a `grov-auth-v1` payload, never other bytes a program hands it.
import Crypto
import Foundation
import GrovKeysKit
import Testing

/// A post-quantum key standing in for the Secure Enclave's ML-DSA-65 one, which Linux and CI's Macs
/// don't have: only its name and public key matter to the socket.
struct StandInPQKey: GrovSigningKey {
  let publicKey = GrovPublicKey(algorithm: .mlDsa65, raw: Data(repeating: 7, count: 1952))
  func signature(for message: Data, reason: String) throws -> Data { Data(repeating: 1, count: 3309) }
}

/// A key that counts what it was asked to sign, around a real one.
final class CountingKey: GrovSigningKey, @unchecked Sendable {
  let inner: any GrovSigningKey
  private let lock = NSLock()
  private var _asked = 0
  private var _reason = ""
  var asked: Int { lock.withLock { _asked } }
  var reason: String { lock.withLock { _reason } }
  init(_ inner: any GrovSigningKey) { self.inner = inner }
  var publicKey: GrovPublicKey { inner.publicKey }
  func signature(for message: Data, reason: String) throws -> Data {
    lock.withLock {
      _asked += 1
      _reason = reason
    }
    return try inner.signature(for: message, reason: reason)
  }
}

@Suite(.serialized) struct GrovKeysServiceTests {
  struct Served {
    let dir: String
    let socket: GrovKeysSocket
    let pq: CountingKey
    let p256: CountingKey
    var path: String { GrovKeysPaths.keysSocket(home: dir) }

    init() throws {
      dir = try shortTemporaryFolder()
      let pq = CountingKey(StandInPQKey())
      let p256 = CountingKey(P256DeviceKey(MemoryKey()))
      self.pq = pq
      self.p256 = p256
      // The P-256 key is given first; the socket still lists the post-quantum one first.
      socket = GrovKeysSocket(
        path: GrovKeysPaths.keysSocket(home: dir), responder: GrovKeysService(keys: { [p256, pq] }))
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

  /// The six lines a grov host hands out to sign (grov-service's `canonical_signing_payload`):
  /// version, host, challenge id, nonce, repository, time issued.
  static let payload = [
    "grov-auth-v1", "grov.sh", "gch1.eyJpZCI6ImNobF8wMSJ9.c2VhbA", "q3mX0n8oZ5rU1cT9hV2bL7yK4wE6aJ8dS0fG3pR1tYw",
    "keeta/workspace", "2026-12-06T18:00:00.000Z",
  ].joined(separator: "\n")

  @Test func listsEachKeyByAlgorithmPublicKeyAndFingerprintPQCFirst() throws {
    let s = try Served()
    defer { s.close() }
    let keys = try s.ask(["op": "list"])["keys"] as? [[String: String]]
    #expect(
      keys == [
        [
          "algorithm": "ml-dsa-65", "publicKey": s.pq.publicKey.raw.base64EncodedString(),
          "fingerprint": s.pq.publicKey.fingerprint,
        ],
        [
          "algorithm": "p256", "publicKey": s.p256.publicKey.raw.base64EncodedString(),
          "fingerprint": s.p256.publicKey.fingerprint,
        ],
      ])
  }

  @Test func signsAGrovAuthPayloadWithTheKeyItNames() throws {
    let s = try Served()
    defer { s.close() }
    let reply = try s.sign(Self.payload, with: s.p256.publicKey)
    let signature = try #require(Data(base64Encoded: reply["signature"] as? String ?? ""))
    let verifier = try P256.Signing.PublicKey(x963Representation: s.p256.publicKey.raw)
    #expect(
      verifier.isValidSignature(try P256.Signing.ECDSASignature(rawRepresentation: signature), for: Data(Self.payload.utf8)))
    #expect(s.p256.asked == 1)
    #expect(s.pq.asked == 0)
    // Touch ID says where the person is signing in, from the payload's host and repository lines.
    #expect(s.p256.reason == "sign in to grov.sh for keeta/workspace")
  }

  @Test(arguments: [
    "git-sign-in@grov.sh grov.sh keeta/workspace tail",  // the SSH-era challenge
    GrovKeysServiceTests.payload + "\n",  // a trailing newline
    GrovKeysServiceTests.payload.replacingOccurrences(of: "\n", with: "\r\n"),  // CR LF
    "grov-auth-v1",  // nothing after the name
    "grov-auth-v1\nhost grov.sh\nrepository keeta/workspace",  // too few lines
    GrovKeysServiceTests.payload + "\nextra",  // too many lines
    GrovKeysServiceTests.payload.replacingOccurrences(of: "\nkeeta/workspace\n", with: "\n\n"),  // an empty line
    GrovKeysServiceTests.payload.replacingOccurrences(of: "grov-auth-v1", with: "grov-auth-v2"),
    GrovKeysServiceTests.payload.replacingOccurrences(of: "grov-auth-v1", with: "SSHSIG"),
  ])
  func signsNothingButAGrovAuthPayload(_ payload: String) throws {
    let s = try Served()
    defer { s.close() }
    let reply = try s.sign(payload, with: s.p256.publicKey)
    #expect(reply["signature"] == nil)
    #expect(reply["error"] as? String == "not_grov_auth")
    #expect(s.p256.asked == 0)
  }

  @Test func refusesAKeyItDoesntHoldAndARequestItDoesntKnow() throws {
    let s = try Served()
    defer { s.close() }
    let other = P256DeviceKey(MemoryKey()).publicKey
    #expect(try s.sign(Self.payload, with: other)["error"] as? String == "no_such_key")
    #expect(try s.ask(["op": "sign-anything"])["error"] as? String == "unknown_op")
    #expect(s.p256.asked + s.pq.asked == 0)
  }
}
