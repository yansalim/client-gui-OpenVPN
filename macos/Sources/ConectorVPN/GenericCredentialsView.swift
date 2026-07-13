import ConectorVPNCore
import SwiftUI

/// Credenciais extras pedidas pelo OpenVPN fora do fluxo padrão (ex.: HTTP
/// Proxy) — mesmo papel do GenericCredentialsDialog do lado Linux.
struct GenericCredentialsView: View {
    @Bindable var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var username: String = ""
    @State private var password: String = ""
    @FocusState private var focused: Bool

    var body: some View {
        VStack(spacing: 16) {
            if case .genericCredentials(let event) = model.modal {
                Text("Credenciais: \(event.kind)")
                    .font(.headline)

                TextField("Usuário", text: $username)
                    .textFieldStyle(.roundedBorder)
                    .focused($focused)

                SecureField("Senha", text: $password)
                    .textFieldStyle(.roundedBorder)
                    .onSubmit { submit(kind: event.kind) }

                HStack {
                    Button("Cancelar", role: .cancel) { model.cancelModal() }
                    Spacer()
                    Button("Enviar") { submit(kind: event.kind) }
                        .keyboardShortcut(.defaultAction)
                }
            }
        }
        .padding(24)
        .frame(width: 320)
        .onAppear { focused = true }
        .onChange(of: model.modal) { _, newValue in
            if case .genericCredentials = newValue {} else { dismiss() }
        }
    }

    private func submit(kind: String) {
        model.submitGenericCredentials(kind: kind, user: username, pass: password)
    }
}
