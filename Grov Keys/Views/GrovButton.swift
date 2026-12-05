//
//  GrovButton.swift
//  Agent
//
//  Created by Ty Schenk on 11/8/22.
//

import SwiftUI

struct KeetaButton: View {
    @Environment(\.openURL) var openURL
    
    var body: some View {
        Button {
            guard let grovUrl = URL(string: "https://grov.sh") else { return }
            openURL(grovUrl)
        } label: {
            Text("Grov by Keeta, Inc")
                .foregroundStyle(Color(red: 139/255, green: 137/255, blue: 137/255))
        }
        .buttonStyle(.plain)
        .padding(.top, AgentSpacing.small)
    }
}

struct KeetaButton_Previews: PreviewProvider {
    static var previews: some View {
        KeetaButton()
    }
}
