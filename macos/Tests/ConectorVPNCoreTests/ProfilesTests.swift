import Foundation
import Testing

@testable import ConectorVPNCore

private let inlineProfile = """
    client
    dev tun
    proto udp
    remote vpn.example.com 1194
    auth-user-pass
    static-challenge "Digite o token" 1
    # ca comentado.crt
    <ca>
    -----BEGIN CERTIFICATE-----
    ca fake.crt
    key dentro-do-bloco.key
    -----END CERTIFICATE-----
    </ca>
    <tls-auth>
    conteudo
    </tls-auth>
    """

private let externalProfile = """
    client
    remote 10.0.0.1
    ca ca.crt
    cert cliente.crt
    key cliente.key
    auth-user-pass
    """

private let noAuthProfile = """
    client
    remote vpn.example.com 443 tcp
    <ca>
    x
    </ca>
    """

private let credFileProfile = """
    client
    remote vpn.example.com
    auth-user-pass /etc/openvpn/creds.txt
    <ca>
    x
    </ca>
    """

private func writeTemp(_ content: String, dir: URL, name: String = "cliente.ovpn") throws -> String {
    let path = dir.appendingPathComponent(name)
    try content.write(to: path, atomically: true, encoding: .utf8)
    return path.path
}

@Suite struct InspectTests {
    @Test func inlineProfileParsing() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let info = try inspectOvpn(path: try writeTemp(inlineProfile, dir: dir))

        #expect(info.remoteHost == "vpn.example.com")
        #expect(info.remotePort == "1194")
        #expect(info.hasAuthUserPass)
        #expect(info.authUserPassFile == nil)
        #expect(info.hasStaticChallenge)
        #expect(info.externalRefs.isEmpty)
        #expect(info.selfContained)
    }

    @Test func blockContentIsIgnored() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let info = try inspectOvpn(path: try writeTemp(inlineProfile, dir: dir))
        #expect(info.externalRefs.isEmpty)
    }

    @Test func externalRefs() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let info = try inspectOvpn(path: try writeTemp(externalProfile, dir: dir))
        let directives = Set(info.externalRefs.map(\.directive))
        #expect(directives == ["ca", "cert", "key"])
        #expect(!info.selfContained)
    }

    @Test func noAuthUserPass() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let info = try inspectOvpn(path: try writeTemp(noAuthProfile, dir: dir))
        #expect(!info.hasAuthUserPass)
        #expect(buildWarnings(info).contains { $0.contains("auth-user-pass") })
    }

    @Test func credFileWarning() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let info = try inspectOvpn(path: try writeTemp(credFileProfile, dir: dir))
        #expect(info.authUserPassFile == "/etc/openvpn/creds.txt")
        #expect(!info.selfContained)
        #expect(buildWarnings(info).contains { $0.contains("precedência") })
    }
}

@Suite struct ImportTests {
    private func makeDirs() throws -> (src: URL, dest: URL) {
        let src = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let dest = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            .appendingPathComponent("profiles")
        try FileManager.default.createDirectory(at: src, withIntermediateDirectories: true)
        return (src, dest)
    }

    @Test func importCopiesSelfContained() throws {
        let (src, dest) = try makeDirs()
        let result = try importProfile(path: try writeTemp(inlineProfile, dir: src), destDir: dest)
        #expect(result.copied)
        #expect(result.storedPath.hasPrefix(dest.path))
        #expect(FileManager.default.fileExists(atPath: result.storedPath))
        let attrs = try FileManager.default.attributesOfItem(atPath: result.storedPath)
        let perms = (attrs[.posixPermissions] as? NSNumber)?.intValue ?? 0
        #expect(perms & 0o777 == 0o600)
    }

    @Test func importSameFileReuses() throws {
        let (src, dest) = try makeDirs()
        let path = try writeTemp(inlineProfile, dir: src)
        let first = try importProfile(path: path, destDir: dest)
        let second = try importProfile(path: path, destDir: dest)
        #expect(first.storedPath == second.storedPath)
        let contents = try FileManager.default.contentsOfDirectory(atPath: dest.path)
        #expect(contents.count == 1)
    }

    @Test func importNameCollisionDifferentContent() throws {
        let (src, dest) = try makeDirs()
        let first = try importProfile(path: try writeTemp(inlineProfile, dir: src), destDir: dest)

        // Mesmo nome de arquivo ("cliente.ovpn"), conteúdo diferente, vindo de outra pasta —
        // deve forçar o sufixo "-1" em vez de reutilizar o já importado.
        let src2 = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: src2, withIntermediateDirectories: true)
        let otherContent = inlineProfile.replacingOccurrences(of: "1194", with: "443")
        let secondPath = try writeTemp(otherContent, dir: src2, name: "cliente.ovpn")

        let second = try importProfile(path: secondPath, destDir: dest)
        #expect(first.storedPath != second.storedPath)
        let contents = try FileManager.default.contentsOfDirectory(atPath: dest.path)
        #expect(contents.count == 2)
    }

    @Test func importExternalStaysInPlace() throws {
        let (src, dest) = try makeDirs()
        let path = try writeTemp(externalProfile, dir: src)
        let result = try importProfile(path: path, destDir: dest)
        #expect(!result.copied)
        #expect(result.storedPath == URL(fileURLWithPath: path).standardizedFileURL.path)
        #expect(!FileManager.default.fileExists(atPath: dest.path))
        #expect(result.warnings.contains { $0.contains("arquivos externos") })
    }
}
