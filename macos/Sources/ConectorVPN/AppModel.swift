import ConectorVPNCore
import Foundation
import Observation

/// Ponte observável entre o VPNManager (puro, sem UI) e o SwiftUI —
/// equivalente ao papel que window.py + GLib.idle_add cumprem no lado
/// Linux. Todo evento do manager chega numa thread de fundo e é
/// remarshalled para a main actor aqui, nunca direto num @Published.
@MainActor
@Observable
final class AppModel {
    enum Modal: Equatable {
        case none
        case twoFactor(NeedOtpEvent)
        case passphrase(NeedPassphraseEvent)
        case genericCredentials(NeedGenericCredentialsEvent)
    }

    private(set) var manager: VPNManager!

    var connectionState: ConnectionState = .disconnected
    var statusDetail: String = ""
    var tunIP: String = ""
    var trafficText: String = ""
    var logLines: [String] = []
    var modal: Modal = .none
    var toast: String? = nil

    var profileInfo: ProfileInfo? = nil
    var profilePath: String = ""
    var username: String = ""
    var password: String = ""
    var rememberPassword: Bool = false

    /// true assim que connect() é chamado com sucesso até o Exited chegar —
    /// controla o rótulo do botão e se o formulário fica desabilitado
    /// (equivalente a self._active em window.py, e é deliberadamente
    /// diferente de manager.isActive, que só reflete o processo vivo).
    private(set) var sessionActive = false

    private static let maxLogLines = 2000
    private var pendingSecret: (username: String, password: String)?

    init() {
        manager = VPNManager(
            eventsCb: { [weak self] event in
                Task { @MainActor in
                    self?.handle(event)
                }
            },
            spawnOverride: Self.simuladoSpawnOverride()
        )
        restoreConfig()
    }

    /// Modo de desenvolvimento (--simulado, mesma ideia do main.py do lado
    /// Linux): pluga tests/fake_mgmt_server.py no lugar do osascript/openvpn
    /// reais, permitindo clicar o fluxo completo (2FA, conectado,
    /// desconectar) sem root nem VPN. Cenário via CONECTOR_VPN_CENARIO.
    private static func simuladoSpawnOverride() -> VPNManager.SpawnOverride? {
        guard CommandLine.arguments.contains("--simulado") else { return nil }
        let scenario = ProcessInfo.processInfo.environment["CONECTOR_VPN_CENARIO"] ?? "simulado"
        let thisFile = URL(fileURLWithPath: #filePath)
        let repoRoot =
            thisFile
            .deletingLastPathComponent()  // ConectorVPN
            .deletingLastPathComponent()  // Sources
            .deletingLastPathComponent()  // macos
            .deletingLastPathComponent()  // raiz do repositório
        let fakeServerPath = repoRoot.appendingPathComponent("tests/fake_mgmt_server.py").path
        guard FileManager.default.fileExists(atPath: fakeServerPath) else { return nil }

        return { socketPath, _ in
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/usr/bin/env")
            proc.arguments = ["python3", fakeServerPath, "--socket", socketPath, "--scenario", scenario]
            try proc.run()
            return proc
        }
    }

    var statusTitle: String {
        switch connectionState {
        case .disconnected: return "Desconectado"
        case .authorizing: return "Autorizando…"
        case .connecting: return "Conectando…"
        case .waitingTwoFactor: return "Aguardando código 2FA…"
        case .connected: return "Conectado"
        case .disconnecting: return "Encerrando…"
        case .failed: return "Falha na conexão"
        }
    }

    var statusDisplayDetail: String {
        if connectionState == .connected {
            return tunIP.isEmpty ? "" : "IP: \(tunIP)"
        }
        return statusDetail == statusTitle ? "" : statusDetail
    }

    var actionLabel: String {
        guard sessionActive else { return "Entrar" }
        return connectionState == .connected ? "Desconectar" : "Cancelar"
    }

    var isBusy: Bool {
        [.authorizing, .connecting, .waitingTwoFactor, .disconnecting].contains(connectionState)
    }

    // MARK: - Ações vindas da UI

    func actionTapped() {
        if sessionActive {
            manager.disconnect()
        } else {
            connectTapped()
        }
    }

    private func connectTapped() {
        guard !profilePath.isEmpty else {
            toast = "Selecione ou arraste um arquivo .ovpn primeiro."
            return
        }
        guard FileManager.default.fileExists(atPath: profilePath) else {
            toast = "O arquivo do perfil não existe mais."
            return
        }
        guard !username.trimmingCharacters(in: .whitespaces).isEmpty, !password.isEmpty else {
            toast = "Preencha usuário e senha."
            return
        }
        saveConfig()
        if rememberPassword {
            pendingSecret = (username, password)
        } else {
            pendingSecret = nil
            Keychain.clear(profile: profilePath, username: username)
        }
        do {
            try manager.connect(profilePath: profilePath, username: username, password: password)
            sessionActive = true
            logLines.removeAll()
        } catch {
            toast = error.localizedDescription
        }
    }

    func importSelectedProfile(at path: String) {
        guard path.hasSuffix(".ovpn") || path.hasSuffix(".conf") else {
            toast = "Escolha um arquivo .ovpn ou .conf."
            return
        }
        do {
            let result = try importProfile(
                path: path, destDir: ConfigStore.profilesDir())
            profilePath = result.storedPath
            profileInfo = result.info
            if let warning = result.warnings.first {
                toast = warning
            }
            saveConfig()
        } catch {
            toast = "Não foi possível importar o perfil: \(error.localizedDescription)"
        }
    }

    func submitOtp(_ otp: String) {
        modal = .none
        try? manager.submitOtp(otp)
    }

    func submitPassphrase(_ passphrase: String) {
        modal = .none
        manager.submitPassphrase(passphrase)
    }

    func submitGenericCredentials(kind: String, user: String, pass: String) {
        modal = .none
        manager.submitGenericCredentials(kind: kind, username: user, password: pass)
    }

    func cancelModal() {
        modal = .none
        manager.cancel2FA()
    }

    // MARK: - Eventos do manager (já na main actor)

    private func handle(_ event: ManagerEvent) {
        switch event {
        case .stateChanged(let sc):
            connectionState = sc.state
            statusDetail = sc.detail
            if sc.state == .connected {
                tunIP = sc.tunIP
                if let pending = pendingSecret {
                    pendingSecret = nil
                    try? Keychain.store(
                        profile: profilePath, username: pending.username, password: pending.password)
                }
            } else {
                trafficText = ""
            }
            if sc.state == .failed, !sc.detail.isEmpty {
                toast = sc.detail
            }
        case .needOtp(let e):
            modal = .twoFactor(e)
        case .needPassphrase(let e):
            modal = .passphrase(e)
        case .needGenericCredentials(let e):
            modal = .genericCredentials(e)
        case .log(let e):
            appendLog(e.line)
        case .traffic(let e):
            trafficText = "↓ \(humanBytes(e.rx))  •  ↑ \(humanBytes(e.tx))"
        case .exited(let e):
            modal = .none
            sessionActive = false
            if e.clean {
                connectionState = .disconnected
                statusDetail = ""
            }
        }
    }

    private func appendLog(_ line: String) {
        logLines.append(line)
        if logLines.count > Self.maxLogLines {
            logLines.removeFirst(logLines.count - Self.maxLogLines)
        }
    }

    // MARK: - Configuração

    private func saveConfig() {
        let cfg = AppConfig(
            profilePath: profilePath,
            profileName: profileInfo?.name ?? "",
            username: username,
            rememberPassword: rememberPassword
        )
        try? ConfigStore.save(cfg)
    }

    private func restoreConfig() {
        let cfg = ConfigStore.load()
        username = cfg.username
        rememberPassword = cfg.rememberPassword
        if !cfg.profilePath.isEmpty, FileManager.default.fileExists(atPath: cfg.profilePath) {
            profilePath = cfg.profilePath
            profileInfo = try? inspectOvpn(path: cfg.profilePath)
            if cfg.rememberPassword, !cfg.username.isEmpty,
                let saved = Keychain.lookup(profile: cfg.profilePath, username: cfg.username)
            {
                password = saved
            }
        }
    }
}

private func humanBytes(_ count: Int) -> String {
    var value = Double(count)
    let units = ["B", "KB", "MB", "GB", "TB"]
    for (index, unit) in units.enumerated() {
        if value < 1024 || index == units.count - 1 {
            return unit == "B"
                ? String(format: "%.0f %@", value, unit)
                : String(format: "%.1f %@", value, unit)
        }
        value /= 1024
    }
    return "\(count) B"
}
