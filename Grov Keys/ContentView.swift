import Foundation
import GrovKeysKit
import SwiftUI

struct ContentView: View {
    
    @ObservedObject var keetaAgent: KeetaAgent = Dependencies.all.keetaAgent
    
    var body: some View {
        VStack(alignment: .leading) {
            let isReady = keetaAgent.gpgKey != nil && keetaAgent.sshKey != nil
            
            HeaderView(workspaceConnected: keetaAgent.workspaceConnected, isReady: isReady, connect: keetaAgent.startConnect)
                .padding(.bottom, AgentSpacing.large)
            
            if keetaAgent.socketState == .standingBy {
                Text("Served by Grov for Mac. Grov Keys takes over if it quits.")
                    .font(.callout)
                    .foregroundColor(GrovColor.dim)
                    .padding(.bottom, AgentSpacing.medium)
            }
            
            if let gpgKey = keetaAgent.gpgKey, let sshKey = keetaAgent.sshKey {
                if let grovKey = keetaAgent.grovKey {
                    GrovKeyCard(key: grovKey)
                        .padding(.bottom, AgentSpacing.large)
                }
                KeyView(gpgKey: gpgKey, sshKey: sshKey, showsSSH: keetaAgent.sshOn)
                Toggle(
                    "SSH for git repositories hosted elsewhere",
                    isOn: Binding(get: { keetaAgent.sshOn }, set: { keetaAgent.setSSH($0) })
                )
                .toggleStyle(.switch)
                .font(.callout)
                .foregroundColor(GrovColor.dim)
                .padding(.top, AgentSpacing.medium)
            } else {
                GenerateView()
            }
            
            Spacer()
            
            KeetaButton()
        }
        .padding(AgentSpacing.large)
        .background(GrovColor.ground)
        .frame(width: 400)
        .alert(
            "Workspace isn’t connected",
            isPresented: Binding(get: { keetaAgent.connectRefusal != nil }, set: { if !$0 { keetaAgent.connectRefusal = nil } }),
            actions: { Button("OK", role: .cancel) {} },
            message: { Text(keetaAgent.connectRefusal ?? "") }
        )
    }
}

/// The Secure Enclave key grov signs in with, by its algorithm and fingerprint.
struct GrovKeyCard: View {
    let key: GrovPublicKey

    var body: some View {
        VStack(alignment: .leading, spacing: AgentSpacing.small) {
            HStack {
                Text("Grov sign-in key")
                    .font(.headline)
                    .foregroundColor(GrovColor.ink)
                Spacer()
                CopyButton(value: key.fingerprint)
            }
            Text(key.algorithm.rawValue)
                .font(.callout)
                .foregroundColor(GrovColor.dim)
            Text(key.fingerprint)
                .font(.system(.caption, design: .monospaced))
                .foregroundColor(GrovColor.dim)
                .fixedSize(horizontal: false, vertical: true)
                .textSelection(.enabled)
        }
        .padding(AgentSpacing.large)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(GrovColor.card)
        .overlay(RoundedRectangle(cornerRadius: 16).stroke(GrovColor.line, lineWidth: 1))
        .cornerRadius(16)
    }
}

#if DEBUG
struct ContentView_Previews: PreviewProvider {
    static var previews: some View {
        ContentView()
    }
}
#endif
