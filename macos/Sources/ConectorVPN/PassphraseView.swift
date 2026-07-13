import ConectorVPNCore
import SwiftUI

struct PassphraseView: View {
    @Bindable var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var passphrase: String = ""
    @FocusState private var focused: Bool

    var body: some View {
        VStack(spacing: 16) {
            Image(systemName: "lock.fill")
                .font(.system(size: 36))
                .foregroundStyle(Color.accentColor)

            if case .passphrase(let event) = model.modal {
                Text(event.prompt).multilineTextAlignment(.center)
            }

            SecureField("Senha da chave", text: $passphrase)
                .textFieldStyle(.roundedBorder)
                .focused($focused)
                .onSubmit(submit)

            HStack {
                Button("Cancelar", role: .cancel) { model.cancelModal() }
                Spacer()
                Button("Enviar", action: submit)
                    .keyboardShortcut(.defaultAction)
                    .disabled(passphrase.isEmpty)
            }
        }
        .padding(24)
        .frame(width: 320)
        .onAppear { focused = true }
        .onChange(of: model.modal) { _, newValue in
            if case .passphrase = newValue {} else { dismiss() }
        }
    }

    private func submit() {
        guard !passphrase.isEmpty else { return }
        model.submitPassphrase(passphrase)
    }
}
