import Foundation

/// Connect Workspace: makes this Mac's key the person's Signet device in Workspace (Workspace
/// spec 143, SG-1 to SG-6). Signet opens Workspace's page with its key; the person, signed in
/// there, says yes, and Workspace's one-time challenge comes back to `keeta-agent://sign`. Signet
/// signs it after Touch ID and opens the page again with the signature, and the page registers the
/// key and answers at `keeta-agent://connected` or `keeta-agent://refused`. The person's own browser
/// makes every call to Workspace, so Signet holds no Workspace token.
public struct WorkspaceConnect: Sendable, Equatable {
  /// Where people use Workspace.
  public static let app = URL(string: "https://app.workspace.bot")!
  /// The namespace Workspace's device registration signs in (spec 141, CG-121). Never git's, so a
  /// signature made here can't pass for a signed commit.
  public static let namespace = "workspace-signet"

  /// The key's SSH public key line, `ecdsa-sha2-nistp256 …`.
  public let publicKey: String
  /// The device's name in Workspace, such as `Signet C02XL0`.
  public let title: String
  /// Sent with the page and carried back on every link, so only the connection this Mac started is
  /// acted on. Workspace accepts 16 to 100 letters, digits, `_` and `-`.
  public let state: String

  public init(publicKey: String, title: String, state: String = UUID().uuidString) {
    self.publicKey = publicKey
    self.title = title
    self.state = state
  }

  /// The page the person connects on.
  public var url: URL { page([]) }

  /// Signs Workspace's challenge with `key` (Touch ID asks first) and gives the page again, with
  /// the challenge and its signature, to open.
  public func answer(_ challenge: String, with key: any SignetKey) throws -> URL {
    let proof = try SSHSignature.armored(
      Data(challenge.utf8), namespace: Self.namespace, key: key, reason: "connect this Mac to Workspace")
    return page([URLQueryItem(name: "challenge", value: challenge), URLQueryItem(name: "proof", value: proof)])
  }

  public enum Step: Sendable, Equatable {
    /// Workspace asks for this challenge to be signed.
    case sign(challenge: String)
    /// Workspace has the key as the person's Signet device.
    case connected
    /// Workspace or the person said no; the words say why, for the person, or nil when the person
    /// pressed Cancel and there is nothing to tell them.
    case refused(String?)
  }

  /// What a `keeta-agent://` link says about this connection, or nil when the link isn't this
  /// connection's: another state, or a challenge that isn't one Workspace's registration makes, or
  /// another namespace. Signet signs nothing else, so a link someone sends can't get its signature.
  public func step(of link: URL) -> Step? {
    guard link.scheme == "keeta-agent" else { return nil }
    let items = URLComponents(url: link, resolvingAgainstBaseURL: false)?.queryItems ?? []
    func value(_ name: String) -> String? { items.first { $0.name == name }?.value }
    guard value("state") == state else { return nil }
    switch link.host {
    case "sign":
      guard value("namespace") == Self.namespace, let challenge = value("challenge"), Self.isChallenge(challenge)
      else { return nil }
      return .sign(challenge: challenge)
    case "connected":
      return .connected
    case "refused":
      switch value("error") {
      case "cancelled": return .refused(nil)
      case "challenge_ended": return .refused("Connecting took too long. Press Connect Workspace again.")
      case "taken": return .refused("Someone else in Workspace has already added this key.")
      case "signet_off": return .refused("This Workspace doesn’t take keys from Grov Keys.")
      default: return .refused("Workspace couldn’t connect Grov Keys. Press Connect Workspace again.")
      }
    default:
      return nil
    }
  }

  // MARK: -

  /// Workspace's registration challenges are `workspace-signet-` and 24 random bytes in base64url.
  static func isChallenge(_ s: String) -> Bool {
    let prefix = "workspace-signet-"
    guard s.hasPrefix(prefix) else { return false }
    let rest = s.dropFirst(prefix.count)
    return rest.count == 32 && rest.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }
  }

  private func page(_ extra: [URLQueryItem]) -> URL {
    var c = URLComponents(url: Self.app.appendingPathComponent("settings/account/signet"), resolvingAgainstBaseURL: false)!
    c.queryItems = [
      URLQueryItem(name: "key", value: publicKey),
      URLQueryItem(name: "state", value: state),
      URLQueryItem(name: "title", value: title),
    ] + extra
    // A `+` in the key or the signature is a space to URLSearchParams; `/` and `=` stay as they are.
    c.percentEncodedQuery = c.percentEncodedQuery?.replacingOccurrences(of: "+", with: "%2B")
    return c.url!
  }
}
