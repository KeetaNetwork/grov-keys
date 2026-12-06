import Foundation

/// A `grov-auth-v1` sign-in payload: the exact UTF-8 bytes a device signs to sign in to a grov
/// host, lines joined by LF with no trailing newline, the first line `grov-auth-v1`. Grov Keys signs
/// nothing else for grov.
public struct GrovAuth: Sendable, Equatable {
  public static let version = "grov-auth-v1"

  public let lines: [String]

  /// The payload in `bytes`, or nil when they aren't one.
  public init?(_ bytes: Data) {
    guard let text = String(data: bytes, encoding: .utf8), !text.contains("\r"), !text.hasSuffix("\n") else {
      return nil
    }
    let lines = text.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
    guard lines.count > 1, lines[0] == Self.version else { return nil }
    self.lines = lines
  }

  /// The end of the Touch ID prompt's sentence.
  var reason: String { "sign in to Grov" }
}
