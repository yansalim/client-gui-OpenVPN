import ConectorVPNCore
import SwiftUI

/// Janela flutuante de 2FA — cena própria (Window), não uma sheet presa à
/// janela principal, para realmente "flutuar" como no app Linux.
struct TwoFactorView: View {
    @Bindable var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var otp: String = ""
    @FocusState private var focused: Bool

    var body: some View {
        VStack(spacing: 16) {
            Image(systemName: "key.fill")
                .font(.system(size: 36))
                .foregroundStyle(Color.accentColor)

            if case .twoFactor(let event) = model.modal {
                Text(event.text.isEmpty ? "Digite o código de verificação (2FA)." : event.text)
                    .multilineTextAlignment(.center)

                Group {
                    if event.echo {
                        TextField("Código", text: $otp)
                    } else {
                        SecureField("Código", text: $otp)
                    }
                }
                .textFieldStyle(.roundedBorder)
                .focused($focused)
                .onSubmit(submit)
            }

            HStack {
                Button("Cancelar", role: .cancel) { model.cancelModal() }
                Spacer()
                Button("Enviar", action: submit)
                    .keyboardShortcut(.defaultAction)
                    .disabled(otp.isEmpty)
            }
        }
        .padding(24)
        .frame(width: 320)
        .onAppear { focused = true }
        .onChange(of: model.modal) { _, newValue in
            if case .twoFactor = newValue {} else { dismiss() }
        }
    }

    private func submit() {
        guard !otp.isEmpty else { return }
        model.submitOtp(otp)
    }
}
