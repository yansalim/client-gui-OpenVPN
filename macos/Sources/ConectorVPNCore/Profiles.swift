import Foundation

/// Inspeção e importação de perfis .ovpn (módulo puro, sem UI).
/// Espelha `src/conector_vpn/vpn/profiles.py` da versão Linux.

/// Diretivas cujo argumento referencia um arquivo externo. Se alguma delas
/// aparecer com argumento (fora de bloco inline <tag>...</tag>), o perfil
/// depende de arquivos vizinhos e NÃO deve ser copiado para longe deles.
public let externalFileDirectives: Set<String> = [
    "ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2",
    "pkcs12", "extra-certs", "dh", "crl-verify", "secret",
]

public struct ExternalRef: Equatable {
    public let directive: String
    public let value: String
}

public struct ProfileInfo: Equatable {
    public var path: String
    public var name: String
    public var remoteHost: String = ""
    public var remotePort: String = ""
    public var hasAuthUserPass: Bool = false
    public var authUserPassFile: String? = nil
    public var hasStaticChallenge: Bool = false
    public var externalRefs: [ExternalRef] = []

    public var selfContained: Bool {
        externalRefs.isEmpty && authUserPassFile == nil
    }
}

public struct ImportResult: Equatable {
    public let storedPath: String
    public let info: ProfileInfo
    public let copied: Bool
    public let warnings: [String]
}

/// Separa diretiva e argumentos, respeitando aspas simples/duplas.
func splitDirective(_ line: String) -> [String] {
    var tokens: [String] = []
    var current = ""
    var quote: Character? = nil
    for ch in line {
        if let q = quote {
            if ch == q {
                quote = nil
            } else {
                current.append(ch)
            }
        } else if ch == "'" || ch == "\"" {
            quote = ch
        } else if ch == " " || ch == "\t" {
            if !current.isEmpty {
                tokens.append(current)
                current = ""
            }
        } else {
            current.append(ch)
        }
    }
    if !current.isEmpty {
        tokens.append(current)
    }
    return tokens
}

private func isBlockOpen(_ line: String) -> String? {
    guard line.hasPrefix("<"), !line.hasPrefix("</"), line.hasSuffix(">") else { return nil }
    let tag = line.dropFirst().dropLast()
    guard !tag.isEmpty, tag.allSatisfy({ $0.isLetter || $0.isNumber || $0 == "-" }) else { return nil }
    return String(tag)
}

private func isBlockClose(_ line: String, tag: String) -> Bool {
    line == "</\(tag)>"
}

public func inspectOvpn(path: String) throws -> ProfileInfo {
    // Caminho absoluto (equivalente a os.path.abspath).
    let absolutePath = URL(fileURLWithPath: path).standardizedFileURL.path
    var info = ProfileInfo(path: absolutePath, name: (path as NSString).lastPathComponent)

    let data = try Data(contentsOf: URL(fileURLWithPath: path))
    let content = String(decoding: data, as: UTF8.self) // decodificação tolerante (equivalente a errors="replace")
    let lines = content.replacingOccurrences(of: "\r\n", with: "\n").split(
        separator: "\n", omittingEmptySubsequences: false)

    var inBlock: String? = nil

    for rawLine in lines {
        let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
        if line.isEmpty { continue }

        if let block = inBlock {
            if isBlockClose(line, tag: block) {
                inBlock = nil
            }
            continue
        }

        if let tag = isBlockOpen(line) {
            inBlock = tag
            continue
        }

        if line.hasPrefix("#") || line.hasPrefix(";") { continue }

        let tokens = splitDirective(line)
        guard !tokens.isEmpty else { continue }
        let directive = tokens[0].lowercased()
        let args = Array(tokens.dropFirst())

        switch directive {
        case "remote":
            if !args.isEmpty && info.remoteHost.isEmpty {
                info.remoteHost = args[0]
                if args.count > 1 { info.remotePort = args[1] }
            }
        case "auth-user-pass":
            info.hasAuthUserPass = true
            if !args.isEmpty { info.authUserPassFile = args[0] }
        case "static-challenge":
            info.hasStaticChallenge = true
        default:
            if externalFileDirectives.contains(directive) && !args.isEmpty {
                let first = args[0].lowercased()
                if first != "inline" && first != "[inline]" {
                    info.externalRefs.append(ExternalRef(directive: directive, value: args[0]))
                }
            }
        }
    }

    return info
}

public func buildWarnings(_ info: ProfileInfo) -> [String] {
    var warnings: [String] = []
    if !info.hasAuthUserPass {
        warnings.append(
            "Este perfil não pede usuário/senha (sem 'auth-user-pass'); "
                + "os campos abaixo podem ser ignorados pelo OpenVPN."
        )
    }
    if let credFile = info.authUserPassFile {
        warnings.append(
            "O perfil aponta para um arquivo de credenciais próprio "
                + "('auth-user-pass \(credFile)'); ele terá precedência sobre os campos "
                + "da janela."
        )
    }
    if !info.externalRefs.isEmpty {
        let refs = Set(info.externalRefs.map(\.directive)).sorted().joined(separator: ", ")
        warnings.append(
            "O perfil referencia arquivos externos (\(refs)). Ele será usado no "
                + "local original — não mova nem apague esses arquivos."
        )
    }
    return warnings
}

/// Escolhe um destino livre; devolve nil se um arquivo idêntico já existe.
private func uniqueDestination(dir: URL, name: String, source: URL) -> URL? {
    let ext = (name as NSString).pathExtension
    let base = (name as NSString).deletingPathExtension
    var candidate = dir.appendingPathComponent(name)
    var counter = 1
    let fm = FileManager.default
    while fm.fileExists(atPath: candidate.path) {
        if let existing = try? Data(contentsOf: candidate), let new = try? Data(contentsOf: source),
            existing == new
        {
            return nil // já importado, reutiliza
        }
        let candidateName = ext.isEmpty ? "\(base)-\(counter)" : "\(base)-\(counter).\(ext)"
        candidate = dir.appendingPathComponent(candidateName)
        counter += 1
    }
    return candidate
}

/// Importa um perfil escolhido pelo usuário.
///
/// Perfis autocontidos (tudo inline) são copiados para dest_dir, assim o
/// app continua funcionando se o arquivo original for movido/apagado.
/// Perfis com referências externas ficam no local original.
public func importProfile(path: String, destDir: URL) throws -> ImportResult {
    let info = try inspectOvpn(path: path)
    let warnings = buildWarnings(info)

    if !info.selfContained {
        return ImportResult(storedPath: info.path, info: info, copied: false, warnings: warnings)
    }

    let fm = FileManager.default
    try fm.createDirectory(
        at: destDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])

    let source = URL(fileURLWithPath: path)
    guard let destination = uniqueDestination(dir: destDir, name: info.name, source: source) else {
        let existing = destDir.appendingPathComponent(info.name)
        let stored = try inspectOvpn(path: existing.path)
        return ImportResult(
            storedPath: existing.path, info: stored, copied: true, warnings: buildWarnings(stored))
    }

    try fm.copyItem(at: source, to: destination)
    try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: destination.path)
    let stored = try inspectOvpn(path: destination.path)
    return ImportResult(storedPath: destination.path, info: stored, copied: true, warnings: warnings)
}
