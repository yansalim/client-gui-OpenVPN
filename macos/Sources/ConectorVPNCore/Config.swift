import Foundation

/// Persistência de configuração (módulo puro, sem UI).
///
/// Equivalente funcional de `src/conector_vpn/config.py` da versão Linux,
/// mas usando JSON + o local idiomático do macOS
/// (~/Library/Application Support/ConectorVPN/) em vez de configparser + XDG.

public struct AppConfig: Codable, Equatable {
    public var profilePath: String
    public var profileName: String
    public var username: String
    public var rememberPassword: Bool

    public init(
        profilePath: String = "", profileName: String = "", username: String = "",
        rememberPassword: Bool = false
    ) {
        self.profilePath = profilePath
        self.profileName = profileName
        self.username = username
        self.rememberPassword = rememberPassword
    }
}

public enum ConfigStore {
    public static func configDir() -> URL {
        let base =
            FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support")
        return base.appendingPathComponent("ConectorVPN", isDirectory: true)
    }

    public static func configPath() -> URL {
        configDir().appendingPathComponent("config.json")
    }

    public static func profilesDir() -> URL {
        configDir().appendingPathComponent("Profiles", isDirectory: true)
    }

    /// Carrega a configuração salva. Devolve valores padrão se o arquivo não
    /// existir ou estiver corrompido — nunca lança.
    public static func load(path: URL? = nil) -> AppConfig {
        let path = path ?? configPath()
        guard let data = try? Data(contentsOf: path) else { return AppConfig() }
        guard let cfg = try? JSONDecoder().decode(AppConfig.self, from: data) else {
            return AppConfig()
        }
        return cfg
    }

    /// Salva via arquivo temporário + rename atômico, com permissão 0600
    /// (a configuração não contém senha, mas guarda usuário/caminhos).
    public static func save(_ cfg: AppConfig, path: URL? = nil) throws {
        let path = path ?? configPath()
        let dir = path.deletingLastPathComponent()
        try FileManager.default.createDirectory(
            at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])

        let data = try JSONEncoder().encode(cfg)
        let tmp = dir.appendingPathComponent(path.lastPathComponent + ".tmp")
        try data.write(to: tmp)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: tmp.path)

        if FileManager.default.fileExists(atPath: path.path) {
            _ = try FileManager.default.replaceItemAt(path, withItemAt: tmp)
        } else {
            try FileManager.default.moveItem(at: tmp, to: path)
        }
    }
}
