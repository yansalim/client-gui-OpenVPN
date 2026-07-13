import Foundation
import Testing

@testable import ConectorVPNCore

/// Coletor thread-safe de eventos do VPNManager, com espera por predicado e
/// timeout — equivalente ao `Harness.wait_for` (fila + timeout) usado em
/// tests/test_manager.py do lado Linux.
final class EventCollector: @unchecked Sendable {
    private let lock = NSLock()
    private var events: [ManagerEvent] = []
    private let semaphore = DispatchSemaphore(value: 0)

    func append(_ event: ManagerEvent) {
        lock.lock()
        events.append(event)
        lock.unlock()
        semaphore.signal()
    }

    func waitFor(timeout: TimeInterval, predicate: (ManagerEvent) -> Bool) -> ManagerEvent? {
        let deadline = Date().addingTimeInterval(timeout)
        var checked = 0
        while true {
            lock.lock()
            let snapshot = events
            lock.unlock()
            while checked < snapshot.count {
                let ev = snapshot[checked]
                checked += 1
                if predicate(ev) { return ev }
            }
            let remaining = deadline.timeIntervalSinceNow
            if remaining <= 0 { return nil }
            _ = semaphore.wait(timeout: .now() + min(remaining, 0.2))
        }
    }

    var all: [ManagerEvent] {
        lock.lock()
        defer { lock.unlock() }
        return events
    }
}

extension EventCollector {
    func waitForState(_ state: ConnectionState, timeout: TimeInterval = 20) -> StateChangedEvent? {
        guard
            let ev = waitFor(
                timeout: timeout,
                predicate: {
                    if case .stateChanged(let sc) = $0 { return sc.state == state }
                    return false
                }), case .stateChanged(let sc) = ev
        else { return nil }
        return sc
    }

    func waitForNeedOtp(timeout: TimeInterval = 20) -> NeedOtpEvent? {
        guard
            let ev = waitFor(
                timeout: timeout,
                predicate: {
                    if case .needOtp = $0 { return true }
                    return false
                }), case .needOtp(let e) = ev
        else { return nil }
        return e
    }

    func waitForNeedPassphrase(timeout: TimeInterval = 20) -> NeedPassphraseEvent? {
        guard
            let ev = waitFor(
                timeout: timeout,
                predicate: {
                    if case .needPassphrase = $0 { return true }
                    return false
                }), case .needPassphrase(let e) = ev
        else { return nil }
        return e
    }

    func waitForExited(timeout: TimeInterval = 20) -> ExitedEvent? {
        guard
            let ev = waitFor(
                timeout: timeout,
                predicate: {
                    if case .exited = $0 { return true }
                    return false
                }), case .exited(let e) = ev
        else { return nil }
        return e
    }

    func waitForTraffic(
        timeout: TimeInterval = 20, matching: @escaping (TrafficEvent) -> Bool = { _ in true }
    ) -> TrafficEvent? {
        guard
            let ev = waitFor(
                timeout: timeout,
                predicate: {
                    if case .traffic(let t) = $0 { return matching(t) }
                    return false
                }), case .traffic(let t) = ev
        else { return nil }
        return t
    }
}

/// Sobe tests/fake_mgmt_server.py (reaproveitado tal como está do lado
/// Linux) como o "OpenVPN falso" para cada cenário, plugado no VPNManager
/// via spawnOverride — valida que o cliente Swift fala o protocolo
/// corretamente sem precisar de OpenVPN real nem root.
final class Harness {
    let manager: VPNManager
    let collector = EventCollector()
    let profilePath: String
    private let transcriptPath: URL

    init(scenario: String) throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent(
            "cvpn-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)

        let profile = tmp.appendingPathComponent("perfil.ovpn")
        try "client\nremote vpn.example.com 1194\nauth-user-pass\n"
            .write(to: profile, atomically: true, encoding: .utf8)
        profilePath = profile.path

        let transcript = tmp.appendingPathComponent("transcript.jsonl")
        transcriptPath = transcript

        // Caminho curto de propósito: NSTemporaryDirectory() no macOS (algo como
        // /var/folders/xx/xxxxxxxxxxxxxxxxxxxxxxxxxxxx/T/) já é longo demais
        // sozinho para caber no limite de sun_path (104 bytes) de um socket
        // unix — por isso o runtime dir de verdade usa /tmp/conector-vpn-<uid>/
        // e aqui, nos testes, um /tmp/cvpn-t-<sufixo curto>/ equivalente.
        let shortSuffix = UUID().uuidString.prefix(8)
        let runtimeDir = "/tmp/cvpn-t-\(shortSuffix)"
        let fakeServerPath = Harness.locateFakeServer()
        let collectorRef = collector

        manager = VPNManager(
            eventsCb: { ev in collectorRef.append(ev) },
            runtimeDir: runtimeDir,
            spawnOverride: { socketPath, _ in
                let proc = Process()
                proc.executableURL = URL(fileURLWithPath: "/usr/bin/env")
                proc.arguments = [
                    "python3", fakeServerPath,
                    "--socket", socketPath,
                    "--scenario", scenario,
                    "--transcript", transcript.path,
                ]
                try proc.run()
                return proc
            }
        )
    }

    private static func locateFakeServer() -> String {
        let thisFile = URL(fileURLWithPath: #filePath)
        let repoRoot =
            thisFile
            .deletingLastPathComponent()  // ConectorVPNCoreTests
            .deletingLastPathComponent()  // Tests
            .deletingLastPathComponent()  // macos
            .deletingLastPathComponent()  // raiz do repositório
        return repoRoot.appendingPathComponent("tests/fake_mgmt_server.py").path
    }

    /// Comandos enviados ao servidor falso (linha "in" do transcript JSONL).
    func commandsSent() -> [String] {
        guard let data = try? Data(contentsOf: transcriptPath) else { return [] }
        let text = String(decoding: data, as: UTF8.self)
        var result: [String] = []
        for line in text.split(separator: "\n") {
            guard let lineData = String(line).data(using: .utf8),
                let obj = try? JSONSerialization.jsonObject(with: lineData) as? [String: Any],
                obj["dir"] as? String == "in",
                let lineText = obj["line"] as? String
            else { continue }
            result.append(lineText)
        }
        return result
    }
}

@Suite(.serialized) struct VPNManagerIntegrationTests {

    @Test func staticChallengeFullFlow() throws {
        let h = try Harness(scenario: "sc_happy")
        try h.manager.connect(
            profilePath: h.profilePath, username: "maria", password: "s3nh@\"esp\\ecial")

        guard let otp = h.collector.waitForNeedOtp() else {
            Issue.record("NeedOtp não chegou")
            return
        }
        #expect(otp.kind == .staticChallenge)
        #expect(otp.echo)
        #expect(otp.text.contains("autenticador"))

        try h.manager.submitOtp("111222")

        guard let connected = h.collector.waitForState(.connected) else {
            Issue.record("Estado 'connected' não chegou")
            return
        }
        #expect(connected.tunIP == "10.8.0.2")

        #expect(h.collector.waitForTraffic(matching: { $0.rx == 12345 }) != nil)

        h.manager.disconnect()
        guard let exited = h.collector.waitForExited() else {
            Issue.record("Exited não chegou")
            return
        }
        #expect(exited.clean)
        #expect(!h.manager.isActive)

        let passwordCmds = h.commandsSent().filter { $0.hasPrefix("password \"Auth\"") }
        #expect(passwordCmds.count == 1)
        let expectedPassword = scrv1Password(password: "s3nh@\"esp\\ecial", otp: "111222")
        #expect(passwordCmds.first?.contains(expectedPassword) == true)
    }

    @Test func dynamicChallengeFullFlow() throws {
        let h = try Harness(scenario: "crv1")
        try h.manager.connect(profilePath: h.profilePath, username: "maria", password: "senha1")

        guard let otp = h.collector.waitForNeedOtp() else {
            Issue.record("NeedOtp não chegou")
            return
        }
        #expect(otp.kind == .dynamic)
        #expect(otp.text.contains("token"))

        try h.manager.submitOtp("222333")
        #expect(h.collector.waitForState(.connected) != nil)

        h.manager.disconnect()
        #expect(h.collector.waitForExited() != nil)

        let commands = h.commandsSent()
        let passwordCmds = commands.filter { $0.hasPrefix("password \"Auth\"") }
        let usernameCmds = commands.filter { $0.hasPrefix("username \"Auth\"") }
        #expect(passwordCmds.count == 2)
        #expect(passwordCmds[0].contains("\"senha1\""))
        #expect(passwordCmds[1].contains("\"CRV1::xyzSTATE123==::222333\""))
        // o usuário da resposta ao desafio vem do servidor, não do campo digitado
        #expect(usernameCmds[1].contains("\"user-from-server\""))
    }

    @Test func plainAuthFailure() throws {
        let h = try Harness(scenario: "auth_fail")
        try h.manager.connect(profilePath: h.profilePath, username: "maria", password: "errada")

        guard let failed = h.collector.waitForState(.failed) else {
            Issue.record("Estado 'failed' não chegou")
            return
        }
        #expect(failed.detail.contains("Senha incorreta"))

        guard let exited = h.collector.waitForExited() else {
            Issue.record("Exited não chegou")
            return
        }
        #expect(!exited.clean)
        #expect(exited.message.contains("Senha incorreta"))
    }

    @Test func privateKeyPassphraseFlow() throws {
        let h = try Harness(scenario: "private_key")
        try h.manager.connect(profilePath: h.profilePath, username: "maria", password: "senha1")

        #expect(h.collector.waitForNeedPassphrase() != nil)
        h.manager.submitPassphrase("chave-secreta")

        #expect(h.collector.waitForState(.connected) != nil)
        h.manager.disconnect()
        #expect(h.collector.waitForExited() != nil)

        let pkCmds = h.commandsSent().filter { $0.hasPrefix("password \"Private Key\"") }
        #expect(pkCmds == ["password \"Private Key\" \"chave-secreta\""])
    }

    @Test func crTextFlow() throws {
        let h = try Harness(scenario: "cr_text")
        try h.manager.connect(profilePath: h.profilePath, username: "maria", password: "senha1")

        guard let otp = h.collector.waitForNeedOtp() else {
            Issue.record("NeedOtp não chegou")
            return
        }
        #expect(otp.kind == .crText)

        try h.manager.submitOtp("999888")
        #expect(h.collector.waitForState(.connected) != nil)
        h.manager.disconnect()
        #expect(h.collector.waitForExited() != nil)

        let crCmds = h.commandsSent().filter { $0.hasPrefix("cr-response") }
        #expect(crCmds == ["cr-response " + Data("999888".utf8).base64EncodedString()])
    }

    @Test func unexpectedDropReportsFailure() throws {
        let h = try Harness(scenario: "drop")
        try h.manager.connect(profilePath: h.profilePath, username: "maria", password: "senha1")

        #expect(h.collector.waitForState(.connected) != nil)
        guard let exited = h.collector.waitForExited() else {
            Issue.record("Exited não chegou")
            return
        }
        #expect(!exited.clean)
        #expect(exited.message.contains("inesperadamente"))
        #expect(!h.manager.isActive)
    }
}
