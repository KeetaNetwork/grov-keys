import SwiftUI

/// Connect Workspace: opens Workspace's page, where the person, signed in, makes this Mac's key
/// their Signet device. Connecting again only updates the device, so the button stays a way back
/// after the key was removed in Workspace.
struct WorkspaceButton: View {
    @Environment(\.openURL) var openURL
    
    let connected: Bool
    /// Starts a connection and gives the page to open.
    let connect: () -> URL?
    
    var body: some View {
        Button(action: {
            if let page = connect() {
                openURL(page)
            }
        }) {
            HStack(spacing: 0) {
                if connected {
                    Image(systemName: "checkmark.circle")
                        .foregroundColor(KeetaColor.green)
                        .padding(.trailing, AgentSpacing.small)
                    Text("Workspace connected")
                } else {
                    Text("Connect Workspace")
                }
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 15)
            .background(KeetaColor.black)
            .foregroundColor(KeetaColor.yellow)
            .cornerRadius(25)
        }
        .buttonStyle(.plain)
        .help(connected ? "Connect again if you removed this Mac’s key in Workspace" : "Sign your commits as you on Workspace Code")
    }
}

#if DEBUG
struct WorkspaceButton_Previews: PreviewProvider {
    static var previews: some View {
        VStack {
            WorkspaceButton(connected: false, connect: { URL(string: "https://example.com") })
            WorkspaceButton(connected: true, connect: { URL(string: "https://example.com") })
        }
    }
}
#endif
