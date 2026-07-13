import Foundation

/// Parser e construtores do protocolo da interface de gerenciamento do OpenVPN.
///
/// Módulo puro (sem AppKit/SwiftUI, sem I/O): recebe linhas de texto e devolve
/// eventos tipados; monta os comandos de resposta com o escaping exigido pelo
/// parser de comandos do OpenVPN.
///
/// Referência: management-notes.txt distribuído com o OpenVPN (Management
/// Interface v3) e a especificação de challenge/response (SCRV1/CRV1).
/// Espelha, campo a campo, `src/conector_vpn/vpn/protocol.py` da versão Linux.

public enum ManagementProtocolError: Error, LocalizedError, Equatable {
    case invalidCredential(String)

    public var errorDescription: String? {
        switch self {
        case .invalidCredential(let message):
            return message
        }
    }
}

// MARK: - Construtores de comandos (GUI -> OpenVPN)

/// Rejeita CR/LF/NUL — o protocolo é baseado em linhas e não os aceita em credenciais.
@discardableResult
public func validateCredential(_ value: String) throws -> String {
    if value.contains("\r") || value.contains("\n") || value.contains("\0") {
        throw ManagementProtocolError.invalidCredential(
            "Usuário, senha e token não podem conter quebras de linha."
        )
    }
    return value
}

/// Escapa um argumento conforme o parser de comandos do OpenVPN: dentro de
/// aspas duplas, só barra invertida e a própria aspa dupla são especiais.
/// A ordem importa — barra invertida primeiro, depois aspas.
public func escapeArg(_ value: String) -> String {
    let escaped = value
        .replacingOccurrences(of: "\\", with: "\\\\")
        .replacingOccurrences(of: "\"", with: "\\\"")
    return "\"\(escaped)\""
}

private func base64Of(_ value: String) -> String {
    Data(value.utf8).base64EncodedString()
}

public func cmdUsername(kind: String, username: String) throws -> String {
    "username \(escapeArg(kind)) \(escapeArg(try validateCredential(username)))"
}

public func cmdPassword(kind: String, secret: String) throws -> String {
    "password \(escapeArg(kind)) \(escapeArg(try validateCredential(secret)))"
}

/// Senha no formato de resposta a desafio estático (static-challenge).
public func scrv1Password(password: String, otp: String) -> String {
    "SCRV1:\(base64Of(password)):\(base64Of(otp))"
}

/// Senha no formato de resposta a desafio dinâmico (CRV1). O state_id é
/// opaco: volta exatamente como veio do servidor. Campos de flags e
/// usuário ficam vazios por especificação.
public func crv1Password(stateId: String, otp: String) throws -> String {
    try validateCredential(otp)
    return "CRV1::\(stateId)::\(otp)"
}

/// Resposta a um desafio CR_TEXT (AUTH_PENDING, OpenVPN 2.5+).
public func cmdCrResponse(_ response: String) -> String {
    "cr-response \(base64Of(response))"
}

/// Versão de um comando segura para log (sem credenciais).
public func scrubCommand(_ command: String) -> String {
    for prefix in ["username ", "password ", "cr-response "] {
        if command.hasPrefix(prefix) {
            let parts = command.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: false)
                .map(String.init)
            if parts.count >= 3 {
                return "\(parts[0]) \(parts[1]) ***"
            }
            return "\(parts[0]) ***"
        }
    }
    return command
}

// MARK: - Eventos (OpenVPN -> GUI)

public struct StaticChallenge: Equatable {
    public let echo: Bool
    public let text: String
}

public struct DynamicChallenge: Equatable {
    public let flags: Set<String> // subconjunto de {"R", "E"}
    public let stateId: String
    public let username: String // já decodificado de base64 (ou "" se inválido)
    public let text: String

    public var responseRequired: Bool { flags.contains("R") }
    public var echo: Bool { flags.contains("E") }
}

public struct StateChange: Equatable {
    public let timestamp: String
    public let name: String
    public let description: String
    public let tunIP: String
    public let remoteIP: String
    public let extra: [String]
}

public struct LogLine: Equatable {
    public let timestamp: String
    public let flags: String
    public let text: String
}

public struct CrTextChallenge: Equatable {
    public let flags: Set<String> // subconjunto de {"R", "E"}
    public let text: String

    public var echo: Bool { flags.contains("E") }
}

public enum ManagementEvent: Equatable {
    case hold(seconds: Int)
    case needCredentials(kind: String, staticChallenge: StaticChallenge?)
    case needPassphrase(kind: String)
    case verificationFailed(kind: String, reason: String?, dynamic: DynamicChallenge?)
    case authTokenPushed
    case stateChange(StateChange)
    case logLine(LogLine)
    case byteCount(rx: Int, tx: Int)
    case crTextChallenge(CrTextChallenge)
    case info(String)
    case fatal(String)
    case replySuccess(String)
    case replyError(String)
    case replyEnd
    case replyBody(String)
    case unknown(String)
}

// MARK: - Parser

private let needUserPassPattern =
    "^>PASSWORD:Need '([^']+)' username/password(?: SC:(\\d+),(.*))?$"
private let needPasswordPattern =
    "^>PASSWORD:Need '([^']+)' password$"
private let verificationFailedPattern =
    "^>PASSWORD:Verification Failed: '([^']+)'(?: \\['(.*)'\\])?$"
private let crv1Pattern =
    "^CRV1:([^:]*):([^:]*):([^:]*):(.*)$"

/// Casa `pattern` inteiro contra `text` (âncoras ^/$ já no padrão) e devolve
/// os grupos capturados (índice 0 = casamento completo), ou nil se não bater.
private func regexMatch(
    _ pattern: String, in text: String, options: NSRegularExpression.Options = []
) -> [String?]? {
    guard let re = try? NSRegularExpression(pattern: pattern, options: options) else { return nil }
    let ns = text as NSString
    guard let match = re.firstMatch(in: text, range: NSRange(location: 0, length: ns.length)) else {
        return nil
    }
    var groups: [String?] = []
    for i in 0..<match.numberOfRanges {
        let range = match.range(at: i)
        groups.append(range.location == NSNotFound ? nil : ns.substring(with: range))
    }
    return groups
}

private func parseCRV1(reason: String) -> DynamicChallenge? {
    guard let g = regexMatch(crv1Pattern, in: reason, options: [.dotMatchesLineSeparators]) else {
        return nil
    }
    let flags = Set(
        (g[1] ?? "").split(separator: ",").map(String.init).filter { !$0.isEmpty }
    )
    let stateId = g[2] ?? ""
    var username = ""
    if let userB64 = g[3], let data = Data(base64Encoded: userB64),
        let decoded = String(data: data, encoding: .utf8)
    {
        username = decoded
    }
    return DynamicChallenge(flags: flags, stateId: stateId, username: username, text: g[4] ?? "")
}

private func parsePasswordLine(_ line: String) -> ManagementEvent {
    if let g = regexMatch(needUserPassPattern, in: line) {
        let kind = g[1] ?? ""
        var staticChallenge: StaticChallenge? = nil
        if let scFlag = g[2] {
            let echo = ((Int(scFlag) ?? 0) & 1) != 0
            staticChallenge = StaticChallenge(echo: echo, text: g[3] ?? "")
        }
        return .needCredentials(kind: kind, staticChallenge: staticChallenge)
    }
    if let g = regexMatch(needPasswordPattern, in: line) {
        return .needPassphrase(kind: g[1] ?? "")
    }
    if let g = regexMatch(verificationFailedPattern, in: line) {
        let reason = g[2]
        let dynamic = reason.flatMap { $0.isEmpty ? nil : parseCRV1(reason: $0) }
        return .verificationFailed(kind: g[1] ?? "", reason: reason, dynamic: dynamic)
    }
    if line.hasPrefix(">PASSWORD:Auth-Token:") {
        return .authTokenPushed
    }
    return .unknown(line)
}

private func parseStateLine(_ payload: String) -> StateChange {
    var parts = payload.split(separator: ",", omittingEmptySubsequences: false).map(String.init)
    while parts.count < 5 { parts.append("") }
    return StateChange(
        timestamp: parts[0], name: parts[1], description: parts[2],
        tunIP: parts[3], remoteIP: parts[4], extra: Array(parts.dropFirst(5))
    )
}

/// Extrai os dígitos no final da linha (equivalente ao grupo opcional final
/// do regex `^>HOLD:.*?(\d+)?$` do lado Python: como o `.*?` é preguiçoso e
/// o grupo de dígitos é opcional, o efeito líquido é "captura os dígitos
/// finais da linha, se houver"). Devolve 0 se não houver dígitos no final.
private func parseHoldSeconds(_ line: String) -> Int {
    var digits = ""
    for ch in line.reversed() {
        if ch.isNumber {
            digits.append(ch)
        } else {
            break
        }
    }
    guard !digits.isEmpty else { return 0 }
    return Int(String(digits.reversed())) ?? 0
}

/// Converte uma linha (sem terminador) num evento tipado.
public func parseLine(_ line: String) -> ManagementEvent {
    if line.hasPrefix(">PASSWORD:") {
        return parsePasswordLine(line)
    }

    if line.hasPrefix(">HOLD:") {
        return .hold(seconds: parseHoldSeconds(line))
    }

    if line.hasPrefix(">STATE:") {
        return .stateChange(parseStateLine(String(line.dropFirst(">STATE:".count))))
    }

    if line.hasPrefix(">LOG:") {
        var parts = line.dropFirst(">LOG:".count)
            .split(separator: ",", maxSplits: 2, omittingEmptySubsequences: false)
            .map(String.init)
        while parts.count < 3 { parts.append("") }
        return .logLine(LogLine(timestamp: parts[0], flags: parts[1], text: parts[2]))
    }

    if line.hasPrefix(">BYTECOUNT:") {
        let parts = line.dropFirst(">BYTECOUNT:".count)
            .split(separator: ",", omittingEmptySubsequences: false)
            .map(String.init)
        if parts.count >= 2, let rx = Int(parts[0]), let tx = Int(parts[1]) {
            return .byteCount(rx: rx, tx: tx)
        }
        return .unknown(line)
    }

    if line.hasPrefix(">INFOMSG:CR_TEXT:") {
        let payload = String(line.dropFirst(">INFOMSG:CR_TEXT:".count))
        let parts = payload.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
            .map(String.init)
        let flags = Set(
            (parts.first ?? "").split(separator: ",").map(String.init).filter { !$0.isEmpty }
        )
        let text = parts.count > 1 ? parts[1] : ""
        return .crTextChallenge(CrTextChallenge(flags: flags, text: text))
    }

    if line.hasPrefix(">INFO:") {
        return .info(String(line.dropFirst(">INFO:".count)))
    }

    if line.hasPrefix(">FATAL:") {
        return .fatal(String(line.dropFirst(">FATAL:".count)))
    }

    if line.hasPrefix(">") {
        return .unknown(line)
    }

    // Linhas sem ">" são respostas a comandos.
    if line.hasPrefix("SUCCESS:") {
        return .replySuccess(
            String(line.dropFirst("SUCCESS:".count)).trimmingCharacters(in: .whitespacesAndNewlines)
        )
    }
    if line.hasPrefix("ERROR:") {
        return .replyError(
            String(line.dropFirst("ERROR:".count)).trimmingCharacters(in: .whitespacesAndNewlines)
        )
    }
    if line == "END" {
        return .replyEnd
    }
    return .replyBody(line)
}
