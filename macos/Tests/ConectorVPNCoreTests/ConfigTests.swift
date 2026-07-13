import Foundation
import Testing

@testable import ConectorVPNCore

@Suite struct ConfigTests {
    private func tempConfigPath() -> URL {
        FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString)
            .appendingPathComponent("sub")
            .appendingPathComponent("config.json")
    }

    @Test func loadMissingReturnsDefaults() {
        let cfg = ConfigStore.load(path: tempConfigPath())
        #expect(cfg.profilePath == "")
        #expect(cfg.username == "")
        #expect(!cfg.rememberPassword)
    }

    @Test func roundTrip() throws {
        let path = tempConfigPath()
        let cfg = AppConfig(
            profilePath: "/x/y.ovpn", profileName: "y.ovpn", username: "maria",
            rememberPassword: true)
        try ConfigStore.save(cfg, path: path)
        let loaded = ConfigStore.load(path: path)
        #expect(loaded == cfg)

        let attrs = try FileManager.default.attributesOfItem(atPath: path.path)
        let perms = (attrs[.posixPermissions] as? NSNumber)?.intValue ?? 0
        #expect(perms & 0o777 == 0o600)
    }

    @Test func corruptFileTolerated() throws {
        let path = tempConfigPath()
        try FileManager.default.createDirectory(
            at: path.deletingLastPathComponent(), withIntermediateDirectories: true)
        try "isto não é um json válido {{{".write(to: path, atomically: true, encoding: .utf8)
        let cfg = ConfigStore.load(path: path)
        #expect(cfg.username == "")
    }

    @Test func specialCharsInValues() throws {
        let path = tempConfigPath()
        let cfg = AppConfig(profileName: "a b.ovpn", username: "user%com=estranho")
        try ConfigStore.save(cfg, path: path)
        #expect(ConfigStore.load(path: path).username == "user%com=estranho")
    }

    @Test func overwriteExistingFile() throws {
        let path = tempConfigPath()
        try ConfigStore.save(AppConfig(username: "primeiro"), path: path)
        try ConfigStore.save(AppConfig(username: "segundo"), path: path)
        #expect(ConfigStore.load(path: path).username == "segundo")
    }
}
