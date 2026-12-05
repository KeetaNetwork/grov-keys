import SwiftUI

struct GenerateView: View {
    @ObservedObject var keetaAgent: KeetaAgent = Dependencies.all.keetaAgent
    
    @State private var name: String = ""
    @State private var email: String = ""
    @State private var error: String?
    
    var body: some View {
        VStack(alignment: .leading, spacing: AgentSpacing.large) {
            VStack(alignment: .leading, spacing: AgentSpacing.small) {
                Text("Set up Grov Keys")
                    .foregroundColor(GrovColor.ink)
                    .font(.title)
                Text("Your name and email go on the keys Grov Keys makes in your Mac's Secure Enclave.")
                    .font(.title3)
                    .foregroundColor(GrovColor.dim)
                    .fixedSize(horizontal: false, vertical: true)
            }
            VStack(alignment: .leading, spacing: AgentSpacing.medium) {
                Text("Full Name")
                    .foregroundColor(GrovColor.ink)
                    .font(.title3)
                TextField("", text: $name)
                    .foregroundColor(GrovColor.ink)
                    .textFieldStyle(.plain)
                    .padding(.horizontal, 10)
                    .frame(height: 40)
                    .overlay(
                        RoundedRectangle(cornerRadius: 10)
                            .stroke(GrovColor.ink, lineWidth: 1)
                    )
                Text("Email")
                    .foregroundColor(GrovColor.ink)
                    .font(.title3)
                TextField("", text: $email)
                    .foregroundColor(GrovColor.ink)
                    .textFieldStyle(.plain)
                    .padding(.horizontal, 10)
                    .frame(height: 40)
                    .overlay(
                        RoundedRectangle(cornerRadius: 10)
                            .stroke(GrovColor.ink, lineWidth: 1)
                    )
            }
            Button {
                Task {
                    let error = await keetaAgent.createNewKey(for: name, email: email)
                    DispatchQueue.main.async { self.error = error }
                }
            } label: {
                Text("Make My Keys")
                    .font(.title3)
                    .foregroundColor(GrovColor.card)
                    .padding(.horizontal, 20)
                    .padding(.vertical, 20)
            }
            .alert(isPresented: .init(get: { error != nil }, set: { error = $0 ? error : nil })) {
                Alert(title: Text("Grov Keys couldn't finish"), message: Text(error ?? ""), dismissButton: .default(Text("Ok")))
            }
            .buttonStyle(.plain)
            .background(GrovColor.signal)
            .cornerRadius(40)
        }
        .padding(AgentSpacing.large)
        .background(GrovColor.card)
        .overlay(
            RoundedRectangle(cornerRadius: 16)
                .stroke(GrovColor.line, lineWidth: 1)
        )
        .cornerRadius(16)
    }
}

#if DEBUG
struct GenerateView_Previews: PreviewProvider {
    static var previews: some View {
        GenerateView()
    }
}
#endif
