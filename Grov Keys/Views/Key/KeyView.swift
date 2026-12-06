import SwiftUI

struct KeyView: View {
    
    let gpgKey: GPGKey
    let sshKey: SSHKey
    /// The SSH key is shown only while SSH is on.
    var showsSSH = true
    
    var body: some View {
        VStack(alignment: .leading, spacing: AgentSpacing.large) {
            container {
                Group {
                    GPGKeyHeader(key: gpgKey)
                    KeyDivider()
                    GPGKeyText(key: gpgKey)
                }
            }
            if showsSSH {
                container {
                    Group {
                        SSHKeyHeader(key: sshKey)
                        KeyDivider()
                        SSHKeyText(key: sshKey)
                    }
                }
            }
        }
    }
}

extension KeyView {
    private func container<Content: View>(_ content: @escaping () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            content()
        }
        .background(GrovColor.card)
        .overlay(
            RoundedRectangle(cornerRadius: 16)
                .stroke(GrovColor.line, lineWidth: 1)
        )
        .cornerRadius(16)
    }
}

#if DEBUG
struct KeyView_Previews: PreviewProvider {
    static var previews: some View {
        KeyView(
            gpgKey: .preview(),
            sshKey: .preview()
        )
    }
}
#endif
