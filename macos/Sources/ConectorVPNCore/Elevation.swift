import Foundation

/// Funções puras de descoberta do OpenVPN e de elevação de privilégio via
/// osascript — o equivalente no macOS ao `pkexec` usado na versão Linux.
///
/// `osascript -e 'do shell script "..." with administrator privileges'`
/// mostra o diálogo nativo (Touch ID/senha) do macOS. Diferente do pkexec,
/// que monta um argv "achatado" sem shell, o `do shell script` manda o
/// comando para `/bin/sh -c` internamente — por isso o comando do OpenVPN
/// passa por DOIS níveis de escaping: primeiro cada argumento é protegido
/// para o shell (equivalente a shlex.quote), depois o resultado inteiro é
/// escapado para caber dentro do literal de string do AppleScript.

private let homebrewOpenVPNPaths = ["/opt/homebrew/sbin/openvpn", "/usr/local/sbin/openvpn"]

/// Procura o OpenVPN nos dois locais possíveis do Homebrew (Apple Silicon e
/// Intel). Devolve nil se não encontrar — nunca instala nada sozinho.
public func findOpenVPN(fileManager: FileManager = .default) -> String? {
    homebrewOpenVPNPaths.first { fileManager.isExecutableFile(atPath: $0) }
}

/// Caminho padrão a usar mesmo sem confirmar que o binário existe agora
/// (a checagem de existência real acontece em `findOpenVPN`/na conexão).
public func defaultOpenVPNPath(fileManager: FileManager = .default) -> String {
    findOpenVPN(fileManager: fileManager) ?? homebrewOpenVPNPaths[0]
}

/// Equivalente a `shlex.quote`: envolve em aspas simples, escapando aspas
/// simples internas como `'\''`. Deixa strings já "seguras" sem aspas.
public func shellQuote(_ value: String) -> String {
    if value.isEmpty { return "''" }
    let safe = value.allSatisfy {
        $0.isLetter || $0.isNumber || $0 == "_" || $0 == "." || $0 == "/" || $0 == "-"
    }
    if safe { return value }
    return "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
}

/// Monta o argv do comando OpenVPN (sem shell nenhum ainda — isso vira uma
/// única string só na camada de cima, `buildOsascriptArgs`).
public func buildElevatedCommandArgv(openVPNPath: String, profilePath: String, socketPath: String)
    -> [String]
{
    let absoluteProfile = URL(fileURLWithPath: profilePath).standardizedFileURL.path
    return [
        openVPNPath,
        "--config", absoluteProfile,
        "--management", socketPath, "unix",
        "--management-client",
        "--management-query-passwords",
        "--management-hold",
        "--auth-retry", "interact",
        "--verb", "3",
    ]
}

/// Escapa `\` e `"` para caber dentro do literal `"..."` do AppleScript
/// (mesmas duas regras de escaping do protocolo de gerenciamento, mas numa
/// camada totalmente diferente — não confundir uma com a outra).
func appleScriptEscape(_ value: String) -> String {
    value.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
}

/// Monta os argumentos para `osascript` (a chamar como
/// `Process(executable: "/usr/bin/osascript", arguments: buildOsascriptArgs(...))`).
public func buildOsascriptArgs(innerArgv: [String]) -> [String] {
    let innerCommand = innerArgv.map(shellQuote).joined(separator: " ")
    let script = "do shell script \"\(appleScriptEscape(innerCommand))\" with administrator privileges"
    return ["-e", script]
}

public enum ElevationExitKind: Equatable {
    case cancelled
    case denied
    case other
}

/// Interpreta a saída do osascript. Diferente do pkexec (códigos 126/127
/// limpos e documentados), o osascript devolve um código genérico e o
/// motivo real só dá pra inferir lendo o texto do stderr — erro AppleScript
/// -128 ("User canceled.") é o caso documentado de cancelamento; qualquer
/// outra falha cai em "denied" como aproximação best-effort.
public func interpretOsascriptExit(code: Int32, stderrText: String) -> (ElevationExitKind, String) {
    guard code != 0 else { return (.other, "") }
    // stderr vazio não é evidência de falha do osascript (uma falha real dele
    // sempre imprime algo) — sem esse sinal, tratamos como "other" e deixamos
    // a mensagem genérica/último FATAL do OpenVPN assumir, em vez de rotular
    // como "negado" um processo que nem chegou a passar pelo osascript.
    guard !stderrText.isEmpty else { return (.other, "") }
    if stderrText.contains("-128") || stderrText.contains("User canceled") {
        return (.cancelled, "Autorização cancelada.")
    }
    return (.denied, "Autorização negada ou falhou pelo sistema.")
}
