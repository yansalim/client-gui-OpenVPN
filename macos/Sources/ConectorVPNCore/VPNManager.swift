import Foundation
#if canImport(Darwin)
    import Darwin
#endif

/// Orquestra o processo OpenVPN e o canal de gerenciamento (módulo puro,
/// sem SwiftUI). Espelha `src/conector_vpn/vpn/manager.py` da versão Linux.
///
/// Topologia: a GUI escuta num socket unix e o OpenVPN (rodando como root
/// via osascript) conecta nela com --management-client. Se a GUI morrer, o
/// OpenVPN recebe SIGTERM sozinho — nunca sobra processo root órfão. Esse
/// invariante não depende de qual processo é "pai" do OpenVPN (pkexec no
/// Linux, osascript aqui), só de o OpenVPN perder a conexão do socket.

public let maxChallengeRounds = 3
private let disconnectGraceSeconds: TimeInterval = 5.0

private let stateDetailsPT: [String: String] = [
    "RESOLVE": "Resolvendo endereço do servidor…",
    "TCP_CONNECT": "Conectando ao servidor…",
    "WAIT": "Aguardando resposta do servidor…",
    "AUTH": "Autenticando…",
    "GET_CONFIG": "Recebendo configuração…",
    "ASSIGN_IP": "Configurando endereço…",
    "ADD_ROUTES": "Configurando rotas…",
    "AUTH_PENDING": "Aguardando autenticação adicional…",
]

public enum ConnectionState: String, Equatable, Sendable {
    case disconnected, authorizing, connecting, waitingTwoFactor, connected, disconnecting, failed
}

public enum OtpKind: String, Equatable, Sendable {
    case staticChallenge, dynamic, crText
}

public struct StateChangedEvent: Equatable, Sendable {
    public let state: ConnectionState
    public let detail: String
    public let tunIP: String
}

public struct NeedOtpEvent: Equatable, Sendable {
    public let text: String
    public let echo: Bool
    public let kind: OtpKind
}

public struct NeedPassphraseEvent: Equatable, Sendable { public let prompt: String }
public struct NeedGenericCredentialsEvent: Equatable, Sendable { public let kind: String }
public struct LogEvent: Equatable, Sendable { public let line: String }
public struct TrafficEvent: Equatable, Sendable { public let rx: Int; public let tx: Int }
public struct ExitedEvent: Equatable, Sendable { public let clean: Bool; public let message: String }

public enum ManagerEvent: Equatable, Sendable {
    case stateChanged(StateChangedEvent)
    case needOtp(NeedOtpEvent)
    case needPassphrase(NeedPassphraseEvent)
    case needGenericCredentials(NeedGenericCredentialsEvent)
    case log(LogEvent)
    case traffic(TrafficEvent)
    case exited(ExitedEvent)
}

public enum VPNManagerError: Error, LocalizedError, Equatable {
    case alreadyConnecting
    case openVPNNotFound(String)

    public var errorDescription: String? {
        switch self {
        case .alreadyConnecting:
            return "Já existe uma conexão em andamento."
        case .openVPNNotFound(let path):
            return "OpenVPN não encontrado em \(path). Instale com: brew install openvpn"
        }
    }
}

/// Uma conexão por vez. `eventsCb` dispara em threads internas — a camada
/// de UI (SwiftUI) deve embrulhá-lo para marshaling na main thread, do
/// mesmo jeito que window.py faz com GLib.idle_add no lado Linux.
public final class VPNManager: @unchecked Sendable {
    public typealias SpawnOverride = @Sendable (_ socketPath: String, _ profilePath: String) throws ->
        Process

    private let eventsCb: @Sendable (ManagerEvent) -> Void
    private let openVPNPath: String
    private let osascriptPath: String
    private let runtimeDir: String?
    private let spawnOverride: SpawnOverride?

    private let lock = NSRecursiveLock()
    private let sendLock = NSLock()

    private var process: Process?
    private var stderrPipe: Pipe?
    private var listenerFD: Int32 = -1
    private var connectionFD: Int32 = -1
    private var socketPath: String = ""
    private var stopFlag = false
    private var disconnectWorkItem: DispatchWorkItem?

    private var state: ConnectionState = .disconnected
    private var username = ""
    private var password = ""
    private var passphraseKind = "Private Key"
    private var pendingStatic: StaticChallenge?
    private var pendingCrText: CrTextChallenge?
    private var dynamicChallenge: DynamicChallenge?
    private var dynamicOtp: String?
    private var authQueryOpen = false
    private var challengeRounds = 0
    private var aborting = false
    private var userDisconnect = false
    private var failureMessage = ""
    private var lastFatal = ""

    public init(
        eventsCb: @escaping @Sendable (ManagerEvent) -> Void,
        openVPNPath: String? = nil,
        osascriptPath: String = "/usr/bin/osascript",
        runtimeDir: String? = nil,
        spawnOverride: SpawnOverride? = nil
    ) {
        self.eventsCb = eventsCb
        self.openVPNPath = openVPNPath ?? defaultOpenVPNPath()
        self.osascriptPath = osascriptPath
        self.runtimeDir = runtimeDir
        self.spawnOverride = spawnOverride
    }

    // MARK: - API pública

    public var currentState: ConnectionState {
        lock.lock()
        defer { lock.unlock() }
        return state
    }

    public var isActive: Bool {
        lock.lock()
        defer { lock.unlock() }
        return isActiveLocked()
    }

    public func connect(profilePath: String, username: String, password: String) throws {
        try validateCredential(username)
        try validateCredential(password)

        lock.lock()
        if isActiveLocked() {
            lock.unlock()
            throw VPNManagerError.alreadyConnecting
        }
        if spawnOverride == nil && !FileManager.default.isExecutableFile(atPath: openVPNPath) {
            lock.unlock()
            throw VPNManagerError.openVPNNotFound(openVPNPath)
        }
        resetLocked()
        self.username = username
        self.password = password

        let sockPath: String
        let fd: Int32
        do {
            sockPath = try prepareSocketPath()
            fd = try makeUnixListener(at: sockPath)
        } catch {
            lock.unlock()
            throw error
        }
        socketPath = sockPath
        listenerFD = fd

        let proc: Process
        do {
            if let override = spawnOverride {
                proc = try override(sockPath, profilePath)
            } else {
                let argv = buildElevatedCommandArgv(
                    openVPNPath: openVPNPath, profilePath: profilePath, socketPath: sockPath)
                proc = Process()
                proc.executableURL = URL(fileURLWithPath: osascriptPath)
                proc.arguments = buildOsascriptArgs(innerArgv: argv)
                proc.standardInput = FileHandle.nullDevice
                proc.standardOutput = FileHandle.nullDevice
                let errPipe = Pipe()
                proc.standardError = errPipe
                stderrPipe = errPipe
                try proc.run()
            }
        } catch {
            close(fd)
            listenerFD = -1
            lock.unlock()
            throw error
        }
        process = proc
        lock.unlock()

        setState(.authorizing, detail: "Aguardando autorização do sistema…")
        Thread.detachNewThread { [weak self] in self?.acceptLoop() }
        Thread.detachNewThread { [weak self] in self?.waitLoop() }
    }

    public func disconnect() {
        lock.lock()
        guard isActiveLocked() else {
            lock.unlock()
            return
        }
        userDisconnect = true
        let hasChannel = connectionFD >= 0
        lock.unlock()

        setState(.disconnecting, detail: "Encerrando conexão…")
        if hasChannel {
            send("signal SIGTERM")
        }
        // Se ainda não há canal (diálogo de autorização aberto), o HOLD
        // inicial receberá SIGTERM assim que o canal abrir.
        let item = DispatchWorkItem { [weak self] in self?.forceClose() }
        lock.lock()
        disconnectWorkItem = item
        lock.unlock()
        DispatchQueue.global().asyncAfter(deadline: .now() + disconnectGraceSeconds, execute: item)
    }

    public func submitOtp(_ otp: String) throws {
        try validateCredential(otp)
        lock.lock()
        if pendingStatic != nil {
            let pw = scrv1Password(password: password, otp: otp)
            let user = username
            pendingStatic = nil
            lock.unlock()
            answerAuth(username: user, passwordField: pw)
        } else if dynamicChallenge != nil {
            dynamicOtp = otp
            let queryOpen = authQueryOpen
            lock.unlock()
            if queryOpen { answerDynamic() }
        } else if pendingCrText != nil {
            pendingCrText = nil
            lock.unlock()
            send(cmdCrResponse(otp))
            setState(.connecting, detail: "Autenticando…")
        } else {
            lock.unlock()
        }
    }

    public func submitPassphrase(_ passphrase: String) {
        lock.lock()
        let kind = passphraseKind
        lock.unlock()
        if let cmd = try? cmdPassword(kind: kind, secret: passphrase) {
            send(cmd)
        }
        setState(.connecting, detail: "Autenticando…")
    }

    public func submitGenericCredentials(kind: String, username: String, password: String) {
        if let cmd = try? cmdUsername(kind: kind, username: username) { send(cmd) }
        if let cmd = try? cmdPassword(kind: kind, secret: password) { send(cmd) }
    }

    public func cancel2FA() {
        lock.lock()
        aborting = true
        if failureMessage.isEmpty { failureMessage = "Conexão cancelada." }
        pendingStatic = nil
        pendingCrText = nil
        dynamicChallenge = nil
        lock.unlock()
        send("signal SIGTERM")
    }

    // MARK: - Internos

    private func isActiveLocked() -> Bool {
        process?.isRunning ?? false
    }

    private func resetLocked() {
        stopFlag = false
        connectionFD = -1
        stderrPipe = nil
        pendingStatic = nil
        pendingCrText = nil
        dynamicChallenge = nil
        dynamicOtp = nil
        authQueryOpen = false
        challengeRounds = 0
        aborting = false
        userDisconnect = false
        failureMessage = ""
        lastFatal = ""
    }

    private func prepareSocketPath() throws -> String {
        let directory = runtimeDir ?? "/tmp/conector-vpn-\(getuid())"
        try FileManager.default.createDirectory(
            atPath: directory, withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700])
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: directory)
        let path = (directory as NSString).appendingPathComponent("mgmt.sock")
        if FileManager.default.fileExists(atPath: path) {
            try? FileManager.default.removeItem(atPath: path)
        }
        return path
    }

    private func emit(_ event: ManagerEvent) {
        eventsCb(event)
    }

    private func setState(_ newState: ConnectionState, detail: String = "", tunIP: String = "") {
        lock.lock()
        state = newState
        lock.unlock()
        emit(.stateChanged(StateChangedEvent(state: newState, detail: detail, tunIP: tunIP)))
    }

    private func send(_ command: String) {
        sendLock.lock()
        defer { sendLock.unlock() }
        lock.lock()
        let fd = connectionFD
        lock.unlock()
        guard fd >= 0 else { return }
        let bytes = Array((command + "\n").utf8)
        bytes.withUnsafeBufferPointer { ptr in
            guard let base = ptr.baseAddress else { return }
            _ = write(fd, base, ptr.count)
        }
    }

    private func acceptLoop() {
        while true {
            lock.lock()
            let stop = stopFlag
            let active = isActiveLocked()
            let lfd = listenerFD
            lock.unlock()
            if stop || !active || lfd < 0 { return }

            guard pollReadable(fd: lfd, timeoutMillis: 500) else { continue }
            let connFD = accept(lfd, nil, nil)
            if connFD < 0 { continue }

            lock.lock()
            connectionFD = connFD
            lock.unlock()

            Thread.detachNewThread { [weak self] in self?.readerLoop(fd: connFD) }
            send("state on")
            send("log on")
            send("bytecount 2")
            return
        }
    }

    private func readerLoop(fd: Int32) {
        var buffer = Data()
        var chunk = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = chunk.withUnsafeMutableBytes { ptr -> Int in
                guard let base = ptr.baseAddress else { return -1 }
                return read(fd, base, ptr.count)
            }
            if n <= 0 { break }
            buffer.append(contentsOf: chunk[0..<n])

            while let newlineIndex = buffer.firstIndex(of: 0x0A) {
                let lineData = buffer[buffer.startIndex..<newlineIndex]
                var line = String(decoding: lineData, as: UTF8.self)
                buffer.removeSubrange(buffer.startIndex...newlineIndex)
                if line.hasSuffix("\r") { line.removeLast() }
                if line.isEmpty { continue }
                handleEvent(parseLine(line))
            }
        }
    }

    private func handleEvent(_ ev: ManagementEvent) {
        switch ev {
        case .hold:
            lock.lock()
            let shouldAbort = aborting || userDisconnect
            lock.unlock()
            send(shouldAbort ? "signal SIGTERM" : "hold release")

        case .needCredentials(let kind, let staticChallenge):
            onNeedCredentials(kind: kind, staticChallenge: staticChallenge)

        case .needPassphrase(let kind):
            lock.lock()
            passphraseKind = kind
            lock.unlock()
            setState(.waitingTwoFactor, detail: "Aguardando senha da chave privada…")
            emit(.needPassphrase(NeedPassphraseEvent(prompt: "Digite a senha da chave privada (\(kind)).")))

        case .verificationFailed(let kind, let reason, let dynamic):
            onVerificationFailed(kind: kind, reason: reason, dynamic: dynamic)

        case .stateChange(let sc):
            onStateChange(sc)

        case .logLine(let ll):
            if ll.flags.contains("F") {
                lock.lock()
                lastFatal = ll.text
                lock.unlock()
            }
            emit(.log(LogEvent(line: ll.text)))

        case .fatal(let text):
            lock.lock()
            lastFatal = text
            lock.unlock()
            emit(.log(LogEvent(line: "FATAL: " + text)))

        case .byteCount(let rx, let tx):
            emit(.traffic(TrafficEvent(rx: rx, tx: tx)))

        case .crTextChallenge(let ch):
            if ch.flags.contains("R") {
                lock.lock()
                pendingCrText = ch
                lock.unlock()
                setState(.waitingTwoFactor, detail: "Aguardando código 2FA…")
                emit(.needOtp(NeedOtpEvent(text: ch.text, echo: ch.echo, kind: .crText)))
            } else {
                emit(.log(LogEvent(line: ch.text)))
            }

        case .replyError(let text):
            emit(.log(LogEvent(line: "O OpenVPN recusou um comando: " + text)))

        case .replyBody(let text):
            emit(.log(LogEvent(line: text)))

        case .unknown(let raw):
            emit(.log(LogEvent(line: raw)))

        case .authTokenPushed, .info, .replySuccess, .replyEnd:
            break  // silenciosos
        }
    }

    private func onNeedCredentials(kind: String, staticChallenge: StaticChallenge?) {
        guard kind == "Auth" else {
            emit(.needGenericCredentials(NeedGenericCredentialsEvent(kind: kind)))
            return
        }
        lock.lock()
        authQueryOpen = true
        if dynamicChallenge != nil {
            let otp = dynamicOtp
            lock.unlock()
            if otp != nil { answerDynamic() }
            return
        }
        if let sc = staticChallenge {
            pendingStatic = sc
            lock.unlock()
            setState(.waitingTwoFactor, detail: "Aguardando código 2FA…")
            emit(.needOtp(NeedOtpEvent(text: sc.text, echo: sc.echo, kind: .staticChallenge)))
            return
        }
        let user = username
        let pass = password
        lock.unlock()
        answerAuth(username: user, passwordField: pass)
    }

    private func onVerificationFailed(kind: String, reason: String?, dynamic: DynamicChallenge?) {
        lock.lock()
        if aborting || userDisconnect {
            lock.unlock()
            return
        }
        if let dyn = dynamic {
            challengeRounds += 1
            if challengeRounds > maxChallengeRounds {
                lock.unlock()
                fail("Muitas tentativas de 2FA. Conexão abortada.")
                return
            }
            dynamicChallenge = dyn
            dynamicOtp = nil
            lock.unlock()
            setState(.waitingTwoFactor, detail: "Aguardando código 2FA…")
            emit(.needOtp(NeedOtpEvent(text: dyn.text, echo: dyn.echo, kind: .dynamic)))
            return
        }
        lock.unlock()
        let message = (reason?.isEmpty == false) ? reason! : "Usuário, senha ou código 2FA incorretos."
        fail(message)
    }

    private func onStateChange(_ sc: StateChange) {
        switch sc.name {
        case "CONNECTED":
            if sc.description == "SUCCESS" {
                lock.lock()
                challengeRounds = 0
                lock.unlock()
                setState(.connected, detail: "Conectado", tunIP: sc.tunIP)
            } else {
                fail("Falha ao concluir a conexão (\(sc.description.isEmpty ? "erro" : sc.description)).")
            }
        case "RECONNECTING":
            let detail = sc.description.isEmpty ? "Reconectando…" : "Reconectando… (\(sc.description))"
            setState(.connecting, detail: detail)
        case "EXITING":
            lock.lock()
            let ud = userDisconnect
            lock.unlock()
            if ud {
                setState(.disconnecting, detail: "Encerrando conexão…")
            }
        default:
            if let detail = stateDetailsPT[sc.name] {
                lock.lock()
                let cur = state
                lock.unlock()
                if cur != .waitingTwoFactor && cur != .failed {
                    setState(.connecting, detail: detail)
                }
            }
        }
    }

    private func answerAuth(username: String, passwordField: String) {
        if let cmd = try? cmdUsername(kind: "Auth", username: username) { send(cmd) }
        if let cmd = try? cmdPassword(kind: "Auth", secret: passwordField) { send(cmd) }
        lock.lock()
        authQueryOpen = false
        lock.unlock()
        setState(.connecting, detail: "Autenticando…")
    }

    private func answerDynamic() {
        lock.lock()
        guard let challenge = dynamicChallenge, let otp = dynamicOtp else {
            lock.unlock()
            return
        }
        dynamicChallenge = nil
        dynamicOtp = nil
        let fallbackUser = username
        lock.unlock()
        let user = challenge.username.isEmpty ? fallbackUser : challenge.username
        let passwordField = (try? crv1Password(stateId: challenge.stateId, otp: otp)) ?? ""
        answerAuth(username: user, passwordField: passwordField)
    }

    private func fail(_ message: String) {
        lock.lock()
        aborting = true
        if failureMessage.isEmpty { failureMessage = message }
        lock.unlock()
        setState(.failed, detail: message)
        send("signal SIGTERM")
    }

    private func closeChannel() {
        lock.lock()
        let connFD = connectionFD
        let listFD = listenerFD
        connectionFD = -1
        listenerFD = -1
        lock.unlock()
        if connFD >= 0 { close(connFD) }
        if listFD >= 0 { close(listFD) }
    }

    private func forceClose() {
        lock.lock()
        let active = isActiveLocked()
        lock.unlock()
        // Em modo --management-client, fechar o canal faz o OpenVPN sair.
        guard active else { return }
        closeChannel()
    }

    private func waitLoop() {
        guard let proc = process else { return }
        proc.waitUntilExit()
        let code = proc.terminationStatus

        lock.lock()
        stopFlag = true
        disconnectWorkItem?.cancel()
        lock.unlock()

        closeChannel()
        let sockPath = socketPath
        if !sockPath.isEmpty, FileManager.default.fileExists(atPath: sockPath) {
            try? FileManager.default.removeItem(atPath: sockPath)
        }

        lock.lock()
        let wasUserDisconnect = userDisconnect
        let failMsg = failureMessage
        let fatal = lastFatal
        let pipe = stderrPipe
        process = nil
        lock.unlock()

        if wasUserDisconnect {
            setState(.disconnected, detail: "Conexão encerrada.")
            emit(.exited(ExitedEvent(clean: true, message: "Conexão encerrada.")))
            return
        }
        if !failMsg.isEmpty {
            setState(.failed, detail: failMsg)
            emit(.exited(ExitedEvent(clean: false, message: failMsg)))
            return
        }
        if code == 0 {
            setState(.disconnected, detail: "Conexão encerrada.")
            emit(.exited(ExitedEvent(clean: true, message: "Conexão encerrada.")))
            return
        }

        var stderrText = ""
        if let pipe {
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            stderrText = String(data: data, encoding: .utf8) ?? ""
        }
        let (kind, message) = interpretOsascriptExit(code: code, stderrText: stderrText)
        let finalMessage: String
        switch kind {
        case .cancelled, .denied:
            finalMessage = message
        case .other:
            finalMessage =
                fatal.isEmpty
                ? "O OpenVPN encerrou inesperadamente (código \(code))."
                : fatal
        }
        setState(.failed, detail: finalMessage)
        emit(.exited(ExitedEvent(clean: false, message: finalMessage)))
    }
}
