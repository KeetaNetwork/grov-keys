// Connect Workspace (Workspace spec 143, SG-1 to SG-5): Signet opens Workspace's page with its key,
// signs only the registration challenge that comes back for the connection it started, and hears
// how it ended.
import Foundation
import SignetKit
import Testing

@Suite struct WorkspaceConnectTests {
  static let key = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEo3k6d+3vNb/Yu0n5r0=="
  static let challenge = "workspace-signet-AbCdEfGhIjKlMnOpQrStUvWxYz012345"
  let connect = WorkspaceConnect(publicKey: key, title: "Signet C02XL0", state: "s1gnet-state-0123456789")

  /// What the page reads, decoded the way the browser's URLSearchParams decodes it.
  func query(_ url: URL) -> [String: String] {
    var out: [String: String] = [:]
    let encoded = URLComponents(url: url, resolvingAgainstBaseURL: false)?.percentEncodedQuery ?? ""
    for pair in encoded.split(separator: "&") {
      let parts = pair.split(separator: "=", maxSplits: 1).map {
        String($0).replacingOccurrences(of: "+", with: " ").removingPercentEncoding!
      }
      out[parts[0]] = parts.count > 1 ? parts[1] : ""
    }
    return out
  }

  /// SG-1: a `+` in the key is a space to the page, so it goes encoded, and the page reads the key
  /// as Signet sent it.
  @Test func connectingOpensWorkspacesPageWithTheKeyStateAndName() {
    let url = connect.url
    #expect(url.absoluteString.hasPrefix("https://app.workspace.bot/settings/account/signet?"))
    #expect(query(url) == ["key": Self.key, "state": connect.state, "title": "Signet C02XL0"])
  }

  /// Workspace accepts a state of 16 to 100 letters, digits, _ and -.
  @Test func eachConnectionSendsItsOwnStateWorkspaceAccepts() {
    let a = WorkspaceConnect(publicKey: Self.key, title: "t"), b = WorkspaceConnect(publicKey: Self.key, title: "t")
    #expect(a.state != b.state)
    #expect((16...100).contains(a.state.count))
    #expect(a.state.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "_" || $0 == "-") })
  }

  /// SG-3: the challenge is signed in `workspace-signet`, checked by OpenSSH itself, and goes back
  /// to the page with the signature whole, newlines and all.
  @Test func theChallengeIsSignedForWorkspaceAndGoesBackToThePage() throws {
    let link = URL(string: "keeta-agent://sign?challenge=\(Self.challenge)&namespace=workspace-signet&state=\(connect.state)")!
    #expect(connect.step(of: link) == .sign(challenge: Self.challenge))

    let dir = try shortTemporaryFolder()
    defer { try? FileManager.default.removeItem(atPath: dir) }
    let key = MemoryKey()
    let back = query(try connect.answer(Self.challenge, with: key))
    #expect(back["key"] == Self.key && back["state"] == connect.state && back["challenge"] == Self.challenge)
    let proof = try #require(back["proof"])
    #expect(proof.hasPrefix("-----BEGIN SSH SIGNATURE-----\n"))
    #expect(key.reasons == ["connect this Mac to Workspace"])

    try proof.write(toFile: dir + "/sig", atomically: true, encoding: .utf8)
    try "device \(try SSHPublicKey(p256: key.publicKey).line)\n".write(toFile: dir + "/allowed", atomically: true, encoding: .utf8)
    let ok = try run(
      ["ssh-keygen", "-Y", "verify", "-f", dir + "/allowed", "-I", "device", "-n", "workspace-signet", "-s", dir + "/sig"],
      input: Data(Self.challenge.utf8))
    #expect(ok.status == 0, "\(ok.err)")
  }

  /// SG-3, SG-4: a link this Mac didn't start, in another namespace, or carrying something other
  /// than a registration challenge is ignored, so nobody gets a signature by sending a link.
  @Test func onlyThisConnectionsRegistrationChallengeIsSigned() {
    let s = connect.state
    for link in [
      "keeta-agent://sign?challenge=\(Self.challenge)&namespace=workspace-signet&state=other-state-0123456789",
      "keeta-agent://sign?challenge=\(Self.challenge)&namespace=workspace-signet",
      "keeta-agent://sign?challenge=\(Self.challenge)&namespace=git&state=\(s)",
      "keeta-agent://sign?challenge=\(Self.challenge)&state=\(s)",
      "keeta-agent://sign?challenge=tree%20abc&namespace=workspace-signet&state=\(s)",
      "keeta-agent://sign?challenge=workspace-signet-short&namespace=workspace-signet&state=\(s)",
      "keeta-agent://connected?state=other-state-0123456789",
      "keeta-agent://?token=gho_abc&state=\(s)",
      "https://example.com/sign?challenge=\(Self.challenge)&namespace=workspace-signet&state=\(s)",
    ] {
      #expect(connect.step(of: URL(string: link)!) == nil, "\(link)")
    }
  }

  /// SG-3, SG-5: how the page ended it, in words for the person; Cancel needs none.
  @Test func theEndSaysWhatHappened() {
    let s = connect.state
    #expect(connect.step(of: URL(string: "keeta-agent://connected?state=\(s)")!) == .connected)
    #expect(connect.step(of: URL(string: "keeta-agent://refused?state=\(s)&error=cancelled")!) == .refused(nil))
    #expect(
      connect.step(of: URL(string: "keeta-agent://refused?state=\(s)&error=challenge_ended")!)
        == .refused("Connecting took too long. Press Connect Workspace again."))
    #expect(
      connect.step(of: URL(string: "keeta-agent://refused?state=\(s)&error=taken")!)
        == .refused("Someone else in Workspace has already added this key."))
    for code in ["signet_off", "failed", "something_new"] {
      if case .refused(let words)? = connect.step(of: URL(string: "keeta-agent://refused?state=\(s)&error=\(code)")!) {
        // The app is Grov Keys now; a refusal names it, never its old name.
        #expect(words?.contains("Grov Keys") == true)
        #expect(words?.contains("Signet") == false)
      } else {
        Issue.record("\(code) wasn't a refusal")
      }
    }
  }
}
