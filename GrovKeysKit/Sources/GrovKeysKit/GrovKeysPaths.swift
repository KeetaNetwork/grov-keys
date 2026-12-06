import Foundation

/// Where Grov Keys keeps its socket and files, the same for the standalone app, Workspace for Mac and
/// the `workspace` CLI (spec 141 CG-126).
public enum GrovKeysPaths {
  /// the app's own folder: `~/Library/GrovKeys`.
  public static func folder(home: String = NSHomeDirectory()) -> String { home + "/Library/GrovKeys" }

  /// Grov Keys' own socket, where grov asks for keys and sign-in signatures with no SSH on the way
  /// (`GrovKeysService`).
  public static func keysSocket(home: String = NSHomeDirectory()) -> String { folder(home: home) + "/keys.sock" }

  /// The SSH agent's socket, served only while SSH is on (`SSHMode`), for git repositories hosted
  /// elsewhere.
  public static func socket(home: String = NSHomeDirectory()) -> String { folder(home: home) + "/agent.sock" }

  /// Where Keeta Agent served its key, kept leading to `socket` so setups made before still work.
  public static func keetaAgentSocket(home: String = NSHomeDirectory()) -> String {
    home + "/Library/KeetaAgent/Data/socket.ssh"
  }
}
