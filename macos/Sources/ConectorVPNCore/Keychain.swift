import Foundation
#if canImport(Security)
    import Security
#endif

/// Senha lembrada no Keychain nativo do macOS via Security.framework — sem
/// dependência externa nenhuma (diferente da versão Python, que precisa do
/// pacote `keyring` ou de gi.repository.Secret no lado Linux; aqui é a API
/// do próprio sistema).

public enum KeychainError: Error, LocalizedError {
    case unhandled(OSStatus)

    public var errorDescription: String? {
        switch self {
        case .unhandled(let status):
            if let message = SecCopyErrorMessageString(status, nil) as String? {
                return message
            }
            return "Erro de Keychain (código \(status))"
        }
    }
}

public enum Keychain {
    private static let service = "io.github.yansalim.ConectorVPN"

    private static func account(profile: String, username: String) -> String {
        "\(profile)::\(username)"
    }

    private static func baseQuery(profile: String, username: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account(profile: profile, username: username),
        ]
    }

    /// Grava (ou atualiza, se já existir) a senha para o par perfil+usuário.
    public static func store(profile: String, username: String, password: String) throws {
        let passwordData = Data(password.utf8)
        let query = baseQuery(profile: profile, username: username)

        let updateStatus = SecItemUpdate(
            query as CFDictionary, [kSecValueData as String: passwordData] as CFDictionary)
        if updateStatus == errSecSuccess { return }

        guard updateStatus == errSecItemNotFound else {
            throw KeychainError.unhandled(updateStatus)
        }

        var addQuery = query
        addQuery[kSecValueData as String] = passwordData
        addQuery[kSecAttrLabel as String] = "Conector VPN — \(username)"
        let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
        guard addStatus == errSecSuccess else {
            throw KeychainError.unhandled(addStatus)
        }
    }

    /// Devolve a senha salva, ou nil se não houver nenhuma (nunca lança por
    /// "não encontrado" — só por erro genuíno de acesso ao Keychain).
    public static func lookup(profile: String, username: String) -> String? {
        var query = baseQuery(profile: profile, username: username)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let data = result as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    /// Remove a senha salva. Devolve true se removeu ou se já não havia
    /// nada (idempotente, como o clear() do lado Linux).
    @discardableResult
    public static func clear(profile: String, username: String) -> Bool {
        let status = SecItemDelete(baseQuery(profile: profile, username: username) as CFDictionary)
        return status == errSecSuccess || status == errSecItemNotFound
    }
}
