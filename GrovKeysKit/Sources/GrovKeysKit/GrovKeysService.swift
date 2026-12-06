import Foundation

/// Grov Keys' own socket protocol, on `keys.sock`: how grov, and Grov's desktop app's same code,
/// gets the person's keys and a signature on a sign-in to a grov host, with no SSH on the way.
/// Each message is a 4-byte big-endian length and a JSON object.
///
/// - `{"op":"list"}` → `{"keys":[{"algorithm","publicKey","fingerprint"}]}`, post-quantum first;
///   `publicKey` is the raw public key in base64.
/// - `{"op":"sign","fingerprint","payload"}` → `{"signature"}`, both base64. Only a `grov-auth-v1`
///   payload is signed (`GrovAuth`), so a signature made here can't pass for anything else.
/// - Anything else → `{"error"}`: `unknown_op`, `no_such_key`, `not_grov_auth`, `refused` (Touch ID
///   said no, or the key couldn't sign) or `malformed`.
public final class GrovKeysService: SocketResponder {
  private let keys: @Sendable () -> [any GrovSigningKey]
  private let waiting: (@Sendable (Bool) -> Void)?

  /// - Parameters:
  ///   - keys: The keys to offer, read at each request.
  ///   - waiting: Told `true` when a sign request goes to a key (which may ask for Touch ID) and
  ///     `false` once it has answered.
  public init(keys: @escaping @Sendable () -> [any GrovSigningKey], waiting: (@Sendable (Bool) -> Void)? = nil) {
    self.keys = keys
    self.waiting = waiting
  }

  public var probe: Data { Data(#"{"op":"list"}"#.utf8) }

  public func answersProbe(_ reply: Data) -> Bool {
    (try? JSONSerialization.jsonObject(with: reply) as? [String: Any])?["keys"] != nil
  }

  public func respond(to payload: Data, peer: Int32?) -> Data {
    guard let request = try? JSONSerialization.jsonObject(with: payload) as? [String: Any] else {
      return reply(["error": "malformed"])
    }
    switch request["op"] as? String {
    case "list":
      let listed = ordered(keys()).map { key in
        [
          "algorithm": key.publicKey.algorithm.rawValue,
          "publicKey": key.publicKey.raw.base64EncodedString(),
          "fingerprint": key.publicKey.fingerprint,
        ]
      }
      return reply(["keys": listed])
    case "sign":
      guard let fingerprint = request["fingerprint"] as? String,
        let encoded = request["payload"] as? String, let message = Data(base64Encoded: encoded)
      else { return reply(["error": "malformed"]) }
      guard let key = keys().first(where: { $0.publicKey.fingerprint == fingerprint }) else {
        return reply(["error": "no_such_key"])
      }
      guard let auth = GrovAuth(message) else { return reply(["error": "not_grov_auth"]) }
      waiting?(true)
      defer { waiting?(false) }
      guard let signature = try? key.signature(for: message, reason: auth.reason) else {
        return reply(["error": "refused"])
      }
      return reply(["signature": signature.base64EncodedString()])
    default:
      return reply(["error": "unknown_op"])
    }
  }

  /// Post-quantum keys first, then in the order given.
  private func ordered(_ keys: [any GrovSigningKey]) -> [any GrovSigningKey] {
    keys.filter { $0.publicKey.algorithm == .slhDsaSha2_128s } + keys.filter { $0.publicKey.algorithm != .slhDsaSha2_128s }
  }

  private func reply(_ object: [String: Any]) -> Data {
    (try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])) ?? Data(#"{"error":"malformed"}"#.utf8)
  }
}
