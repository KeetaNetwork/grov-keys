import Foundation

/// Whether Grov Keys serves SSH: its agent on `agent.sock` and git signing in SSH's format, for git
/// repositories hosted elsewhere. grov's own repositories never use SSH: they sign in over HTTPS
/// with `keys.sock`.
///
/// Off on a new setup. A Mac whose git already signs through Grov Keys keeps it on until the person
/// says otherwise, so an update breaks nobody's commits. The person's choice, kept in the app's
/// folder, wins either way.
public struct SSHMode: Sendable {
  public let folder: String
  private let git: GitSigning

  public init(folder: String, git: GitSigning = GitSigning()) {
    self.folder = folder
    self.git = git
  }

  private var file: String { folder + "/ssh.json" }

  /// Whether SSH is on. `publicKey` is the device's SSH public key, to see whether git signs with
  /// it; nil when there is no key yet.
  public func isOn(publicKey: SSHPublicKey?) throws -> Bool {
    if let chosen { return chosen }
    guard let publicKey else { return false }
    return try git.current(publicKey: publicKey) == .signingWithGrovKeys
  }

  /// Keeps the person's choice.
  public func choose(_ on: Bool) throws {
    try FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: true)
    let data = try JSONSerialization.data(withJSONObject: ["on": on])
    try data.write(to: URL(fileURLWithPath: file), options: .atomic)
  }

  /// The person's choice, when they made one.
  public var chosen: Bool? {
    guard let data = FileManager.default.contents(atPath: file),
      let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
    else { return nil }
    return object["on"] as? Bool
  }
}
