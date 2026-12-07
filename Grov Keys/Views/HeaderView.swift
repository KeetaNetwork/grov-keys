import SwiftUI

struct HeaderView: View {
    
    let workspaceConnected: Bool
    let isReady: Bool
    let connect: () -> URL?
    
    var body: some View {
        HStack {
            Image("GrovKeysLockup")
                .resizable()
                .scaledToFit()
                .frame(height: 30)
                .accessibilityLabel("Grov Keys")
            
            Spacer()
            
            if isReady {
                WorkspaceButton(connected: workspaceConnected, connect: connect)
            }
        }
    }
}

#if DEBUG
struct HeaderView_Previews: PreviewProvider {
    static var previews: some View {
        VStack {
            HeaderView(workspaceConnected: false, isReady: false, connect: { nil })
            HeaderView(workspaceConnected: false, isReady: true, connect: { URL(string: "https://example.com") })
            HeaderView(workspaceConnected: true, isReady: true, connect: { nil })
        }
    }
}
#endif
