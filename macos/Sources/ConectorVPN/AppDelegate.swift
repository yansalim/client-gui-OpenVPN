import AppKit

/// Confirma antes de sair se a VPN ainda estiver conectada — equivalente ao
/// close-request de window.py no lado Linux. Usa NSAlert.runModal()
/// diretamente: é o ponto de integração AppKit correto para interceptar o
/// encerramento do app a partir do SwiftUI.
final class AppDelegate: NSObject, NSApplicationDelegate {
    var model: AppModel?

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard let model, model.sessionActive else { return .terminateNow }

        let alert = NSAlert()
        alert.messageText = "Desconectar e sair?"
        alert.informativeText =
            "A VPN ainda está conectada. Sair do aplicativo vai encerrar a conexão."
        alert.addButton(withTitle: "Desconectar e sair")
        alert.addButton(withTitle: "Cancelar")
        alert.alertStyle = .warning

        guard alert.runModal() == .alertFirstButtonReturn else {
            return .terminateCancel
        }

        model.manager.disconnect()
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.0) {
            NSApplication.shared.reply(toApplicationShouldTerminate: true)
        }
        return .terminateLater
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        true
    }
}
