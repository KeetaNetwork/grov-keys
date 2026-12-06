import Foundation

/// A `grov-auth-v1` sign-in payload: the exact UTF-8 bytes a device signs to sign in to a grov
/// host. Six lines joined by LF with no trailing newline, as grov hosts build it
/// (grov-service's `canonical_signing_payload`):
///
///     grov-auth-v1
///     <host>
///     <challengeId>
///     <nonce>
///     <repository>
///     <issuedAt>
///
/// Grov Keys signs nothing else for grov.
public struct GrovAuth: Sendable, Equatable {
  public static let version = "grov-auth-v1"

  public let host: String
  public let challengeID: String
  public let nonce: String
  public let repository: String
  public let issuedAt: String

  /// The payload in `bytes`, or nil when they aren't one.
  public init?(_ bytes: Data) {
    guard let text = String(data: bytes, encoding: .utf8) else { return nil }
    let lines = text.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
    guard lines.count == 6, lines[0] == Self.version,
      lines.allSatisfy({ line in
        !line.isEmpty && !line.unicodeScalars.contains { CharacterSet.controlCharacters.contains($0) }
      })
    else { return nil }
    host = lines[1]
    challengeID = lines[2]
    nonce = lines[3]
    repository = lines[4]
    issuedAt = lines[5]
  }

  /// The end of the Touch ID prompt's sentence: where the person is signing in.
  var reason: String { "sign in to \(host) for \(repository)" }
}
