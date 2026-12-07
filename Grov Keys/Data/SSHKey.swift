import Foundation

struct SSHKey: Codable {
    let value: String
    var isUploaded: Bool
    /// Whether a version before 2.2 put it on GitHub as a signing key too; kept so saved keys still read.
    var isSigningKeyUploaded: Bool? = nil
}
