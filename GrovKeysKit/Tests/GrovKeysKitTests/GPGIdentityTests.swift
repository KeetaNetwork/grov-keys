// Keeping the GPG identity's public half in the app's own folder,
// so the later OpenPGP signer without GnuPG keeps the same identity: the key's fingerprint and
// creation time, read from GnuPG's machine-readable listing, and the armored key unchanged.
import Foundation
import GrovKeysKit
import Testing

@Suite struct GPGIdentityTests {
  @Test func readsTheIdentityFromGnuPGsListing() throws {
    let listing = String(decoding: try fixture("gpg-list-keys.txt"), as: UTF8.self)
    let armored = String(decoding: try fixture("gpg-public.asc"), as: UTF8.self)
    let id = try GPGIdentity(listing: listing, keyID: "7CFF9734441AC919", armoredPublicKey: armored)
    #expect(id.fingerprint == "5F1AA0B56C68917E1AEC92117CFF9734441AC919")
    #expect(id.created == Date(timeIntervalSince1970: 1_796_309_143))
    #expect(id.userIDs == ["Grov Keys Test <grov-keys-test@example.com>"])
  }

  /// Keeta Agent may have kept the short id; it names the same key.
  @Test func theShortKeyIDFindsTheKeyToo() throws {
    let listing = String(decoding: try fixture("gpg-list-keys.txt"), as: UTF8.self)
    let id = try GPGIdentity(listing: listing, keyID: "441ac919", armoredPublicKey: "")
    #expect(id.keyID == "7CFF9734441AC919")
    #expect(id.fingerprint == "5F1AA0B56C68917E1AEC92117CFF9734441AC919")
  }

  @Test func aKeyNotInTheListingIsAnError() throws {
    let listing = String(decoding: try fixture("gpg-list-keys.txt"), as: UTF8.self)
    #expect(throws: (any Error).self) { try GPGIdentity(listing: listing, keyID: "0000000000000000", armoredPublicKey: "") }
  }

  @Test func savedInGrovKeysFolderWithTheArmoredKeyUnchanged() throws {
    let dir = try shortTemporaryFolder()
    defer { try? FileManager.default.removeItem(atPath: dir) }
    let listing = String(decoding: try fixture("gpg-list-keys.txt"), as: UTF8.self)
    let armored = String(decoding: try fixture("gpg-public.asc"), as: UTF8.self)
    let id = try GPGIdentity(listing: listing, keyID: "7CFF9734441AC919", armoredPublicKey: armored)
    try id.save(in: dir)
    #expect(try String(contentsOfFile: dir + "/gpg-public.asc", encoding: .utf8) == armored)
    #expect(try GPGIdentity.load(from: dir) == id)
  }
}
