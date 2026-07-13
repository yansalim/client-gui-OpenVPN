import SwiftUI

@main
struct ConectorVPNApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @State private var model = AppModel()

    var body: some Scene {
        WindowGroup("Conector VPN") {
            ContentView(model: model)
                .onAppear { appDelegate.model = model }
        }
        .windowResizability(.contentSize)
        .commands {
            CommandGroup(replacing: .newItem) {}
        }

        Window("Verificação em duas etapas", id: "twofactor") {
            TwoFactorView(model: model)
        }
        .windowResizability(.contentSize)

        Window("Chave privada", id: "passphrase") {
            PassphraseView(model: model)
        }
        .windowResizability(.contentSize)

        Window("Credenciais", id: "genericCredentials") {
            GenericCredentialsView(model: model)
        }
        .windowResizability(.contentSize)
    }
}
