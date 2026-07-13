import Foundation
import Testing

@testable import ConectorVPNCore

@Suite struct ShellQuoteTests {
    @Test func plainTokenUnquoted() {
        #expect(shellQuote("/opt/homebrew/sbin/openvpn") == "/opt/homebrew/sbin/openvpn")
        #expect(shellQuote("--config") == "--config")
    }

    @Test func spacesAreQuoted() {
        #expect(shellQuote("/Users/maria/Meu Perfil.ovpn") == "'/Users/maria/Meu Perfil.ovpn'")
    }

    @Test func embeddedSingleQuoteEscaped() {
        #expect(shellQuote("it's") == "'it'\\''s'")
    }

    @Test func emptyString() {
        #expect(shellQuote("") == "''")
    }

    @Test func shellMetacharactersQuoted() {
        #expect(shellQuote("a;b") == "'a;b'")
        #expect(shellQuote("$(rm -rf ~)") == "'$(rm -rf ~)'")
        #expect(shellQuote("a`b`") == "'a`b`'")
        #expect(shellQuote("a && b") == "'a && b'")
    }
}

@Suite struct OsascriptCommandTests {
    @Test func buildElevatedCommandArgvShape() {
        let argv = buildElevatedCommandArgv(
            openVPNPath: "/opt/homebrew/sbin/openvpn",
            profilePath: "/tmp/perfil.ovpn",
            socketPath: "/tmp/conector-vpn-501/mgmt.sock"
        )
        #expect(argv.first == "/opt/homebrew/sbin/openvpn")
        #expect(argv.contains("--management-client"))
        #expect(argv.contains("--auth-retry"))
        #expect(argv.contains("interact"))
    }

    @Test func appleScriptEscapingOrder() {
        // backslash primeiro, depois aspas — mesma ordem de escapeArg do protocolo.
        #expect(appleScriptEscape("a\"b\\c") == "a\\\"b\\\\c")
    }

    @Test func osascriptArgsWrapEntireCommandInDoShellScript() {
        let argv = ["openvpn", "--config", "/tmp/a b.ovpn"]
        let args = buildOsascriptArgs(innerArgv: argv)
        #expect(args.count == 2)
        #expect(args[0] == "-e")
        #expect(args[1].hasPrefix("do shell script \""))
        #expect(args[1].hasSuffix("\" with administrator privileges"))
        // o espaço dentro de "/tmp/a b.ovpn" precisa estar protegido por aspas simples
        #expect(args[1].contains("'/tmp/a b.ovpn'"))
    }

    @Test func osascriptArgsInjectionAttemptStaysInsideQuotes() {
        // Um profilePath malicioso não deve conseguir escapar do comando OpenVPN.
        let argv = buildElevatedCommandArgv(
            openVPNPath: "/opt/homebrew/sbin/openvpn",
            profilePath: "/tmp/a\"; rm -rf ~ #.ovpn",
            socketPath: "/tmp/s.sock"
        )
        let args = buildOsascriptArgs(innerArgv: argv)
        let script = args[1]
        // A aspa dupla do path deve ter sido escapada (\\\") e não fechar o
        // literal "do shell script \"...\"" prematuramente.
        #expect(!script.contains("rm -rf ~ #.ovpn\" with"))
    }
}

@Suite struct OsascriptExitInterpretationTests {
    @Test func successCodeIsOther() {
        let (kind, message) = interpretOsascriptExit(code: 0, stderrText: "")
        #expect(kind == .other)
        #expect(message.isEmpty)
    }

    @Test func userCanceledDetectedByDashCode() {
        let (kind, _) = interpretOsascriptExit(
            code: 1, stderrText: "execution error: User canceled. (-128)")
        #expect(kind == .cancelled)
    }

    @Test func userCanceledDetectedByPhrase() {
        let (kind, _) = interpretOsascriptExit(code: 1, stderrText: "User canceled.")
        #expect(kind == .cancelled)
    }

    @Test func genericFailureIsDenied() {
        let (kind, message) = interpretOsascriptExit(code: 1, stderrText: "some other error")
        #expect(kind == .denied)
        #expect(!message.isEmpty)
    }
}

@Suite struct OpenVPNDiscoveryTests {
    @Test func findOpenVPNReturnsNilWhenAbsent() {
        // FileManager real: nem sempre há um openvpn instalado na máquina de CI/dev.
        // O teste só garante que a função não lança e devolve algo consistente.
        let result = findOpenVPN()
        if let path = result {
            #expect(FileManager.default.isExecutableFile(atPath: path))
        }
    }

    @Test func defaultOpenVPNPathNeverEmpty() {
        #expect(!defaultOpenVPNPath().isEmpty)
    }
}
