import Foundation
import Testing

@testable import ConectorVPNCore

@Suite struct EscapingTests {
    @Test func simple() {
        #expect(escapeArg("abc") == "\"abc\"")
    }

    @Test func quotesAndBackslashes() {
        #expect(escapeArg("a\"b\\c") == "\"a\\\"b\\\\c\"")
    }

    @Test func spacesKept() {
        #expect(escapeArg("a b") == "\"a b\"")
    }

    @Test func credentialRejectsControlChars() {
        #expect(throws: ManagementProtocolError.self) { try validateCredential("abc\ndef") }
        #expect(throws: ManagementProtocolError.self) { try validateCredential("abc\rdef") }
        #expect(throws: ManagementProtocolError.self) { try validateCredential("abc\0def") }
    }

    @Test func cmdBuilders() throws {
        #expect(try cmdUsername(kind: "Auth", username: "user") == "username \"Auth\" \"user\"")
        #expect(
            try cmdPassword(kind: "Auth", secret: "pa\"ss\\word")
                == "password \"Auth\" \"pa\\\"ss\\\\word\""
        )
    }
}

@Suite struct ChallengeBuilderTests {
    @Test func scrv1ExactBase64() {
        let out = scrv1Password(password: "senha", otp: "123456")
        let parts = out.split(separator: ":").map(String.init)
        #expect(parts[0] == "SCRV1")
        #expect(String(data: Data(base64Encoded: parts[1])!, encoding: .utf8) == "senha")
        #expect(String(data: Data(base64Encoded: parts[2])!, encoding: .utf8) == "123456")
    }

    @Test func scrv1Unicode() {
        let out = scrv1Password(password: "çãü", otp: "tok")
        let b64pass = out.split(separator: ":").map(String.init)[1]
        #expect(String(data: Data(base64Encoded: b64pass)!, encoding: .utf8) == "çãü")
    }

    @Test func crv1OpaqueState() throws {
        #expect(try crv1Password(stateId: "st/4t3+id==", otp: "654321") == "CRV1::st/4t3+id==::654321")
    }

    @Test func crResponse() {
        #expect(cmdCrResponse("123456") == "cr-response " + Data("123456".utf8).base64EncodedString())
    }
}

@Suite struct ParsePasswordTests {
    @Test func needAuthPlain() {
        let ev = parseLine(">PASSWORD:Need 'Auth' username/password")
        #expect(ev == .needCredentials(kind: "Auth", staticChallenge: nil))
    }

    @Test func needAuthStaticChallengeWithCommas() {
        let ev = parseLine(
            ">PASSWORD:Need 'Auth' username/password SC:1,Digite o token, por favor")
        #expect(
            ev
                == .needCredentials(
                    kind: "Auth",
                    staticChallenge: StaticChallenge(echo: true, text: "Digite o token, por favor")))
    }

    @Test func needAuthStaticChallengeNoEcho() {
        let ev = parseLine(">PASSWORD:Need 'Auth' username/password SC:0,Token")
        if case .needCredentials(_, let sc) = ev {
            #expect(sc?.echo == false)
        } else {
            Issue.record("evento inesperado: \(ev)")
        }
    }

    @Test func needPrivateKey() {
        #expect(
            parseLine(">PASSWORD:Need 'Private Key' password") == .needPassphrase(kind: "Private Key"))
    }

    @Test func needHttpProxy() {
        #expect(
            parseLine(">PASSWORD:Need 'HTTP Proxy' username/password")
                == .needCredentials(kind: "HTTP Proxy", staticChallenge: nil))
    }

    @Test func verificationFailedPlain() {
        #expect(
            parseLine(">PASSWORD:Verification Failed: 'Auth'")
                == .verificationFailed(kind: "Auth", reason: nil, dynamic: nil))
    }

    @Test func verificationFailedWithReason() {
        let ev = parseLine(">PASSWORD:Verification Failed: 'Auth' ['Conta bloqueada']")
        #expect(ev == .verificationFailed(kind: "Auth", reason: "Conta bloqueada", dynamic: nil))
    }

    @Test func verificationFailedCRV1WithColonsInText() {
        let userB64 = Data("user".utf8).base64EncodedString()
        let line =
            ">PASSWORD:Verification Failed: 'Auth' "
            + "['CRV1:R,E:stateid123:\(userB64):Digite: o token: agora']"
        let ev = parseLine(line)
        guard case .verificationFailed(let kind, _, let dynamic) = ev, let ch = dynamic else {
            Issue.record("evento inesperado: \(ev)")
            return
        }
        #expect(kind == "Auth")
        #expect(ch.flags == ["R", "E"])
        #expect(ch.stateId == "stateid123")
        #expect(ch.username == "user")
        #expect(ch.text == "Digite: o token: agora")
        #expect(ch.responseRequired)
        #expect(ch.echo)
    }

    @Test func crv1InvalidUsernameBase64() {
        let line = ">PASSWORD:Verification Failed: 'Auth' ['CRV1:R:sid:!!!:txt']"
        guard case .verificationFailed(_, _, let dynamic) = parseLine(line), let ch = dynamic else {
            Issue.record("esperava DynamicChallenge")
            return
        }
        #expect(ch.username == "")
    }

    @Test func authTokenPushed() {
        #expect(parseLine(">PASSWORD:Auth-Token:tok123") == .authTokenPushed)
    }
}

@Suite struct ParseOtherTests {
    @Test func hold() {
        #expect(parseLine(">HOLD:Waiting for hold release:0") == .hold(seconds: 0))
        #expect(parseLine(">HOLD:Waiting for hold release:5") == .hold(seconds: 5))
    }

    @Test func stateConnected8Fields() {
        let ev = parseLine(">STATE:1650000000,CONNECTED,SUCCESS,10.8.0.2,203.0.113.10,1194,,")
        #expect(
            ev
                == .stateChange(
                    StateChange(
                        timestamp: "1650000000", name: "CONNECTED", description: "SUCCESS",
                        tunIP: "10.8.0.2", remoteIP: "203.0.113.10", extra: ["1194", "", ""])))
    }

    @Test func stateShortLine24Style() {
        let ev = parseLine(">STATE:1650000000,WAIT,,,")
        guard case .stateChange(let sc) = ev else {
            Issue.record("evento inesperado")
            return
        }
        #expect(sc.name == "WAIT")
        #expect(sc.tunIP == "")
    }

    @Test func stateVeryShort() {
        let ev = parseLine(">STATE:1650000000,RECONNECTING,ping-restart")
        guard case .stateChange(let sc) = ev else {
            Issue.record("evento inesperado")
            return
        }
        #expect(sc.name == "RECONNECTING")
        #expect(sc.description == "ping-restart")
    }

    @Test func stateIPv6ExtraField() {
        let ev = parseLine(">STATE:1,CONNECTED,SUCCESS,10.8.0.2,1.2.3.4,1194,10.0.0.5,53211,fd00::2")
        guard case .stateChange(let sc) = ev else {
            Issue.record("evento inesperado")
            return
        }
        #expect(sc.extra.contains("fd00::2"))
    }

    @Test func log() {
        let ev = parseLine(">LOG:1650000000,I,Init sequence, completed")
        #expect(
            ev == .logLine(LogLine(timestamp: "1650000000", flags: "I", text: "Init sequence, completed")))
    }

    @Test func bytecount() {
        #expect(parseLine(">BYTECOUNT:1024,2048") == .byteCount(rx: 1024, tx: 2048))
    }

    @Test func crText() {
        let ev = parseLine(">INFOMSG:CR_TEXT:R,E:Digite o código: agora")
        #expect(ev == .crTextChallenge(CrTextChallenge(flags: ["R", "E"], text: "Digite o código: agora")))
        guard case .crTextChallenge(let ch) = ev else { return }
        #expect(ch.echo)
    }

    @Test func infoAndFatal() {
        #expect(
            parseLine(">INFO:OpenVPN Management Interface Version 3")
                == .info("OpenVPN Management Interface Version 3"))
        #expect(parseLine(">FATAL:Cannot open TUN/TAP dev") == .fatal("Cannot open TUN/TAP dev"))
    }

    @Test func replies() {
        #expect(parseLine("SUCCESS: hold release succeeded") == .replySuccess("hold release succeeded"))
        #expect(parseLine("ERROR: bad command") == .replyError("bad command"))
        #expect(parseLine("END") == .replyEnd)
        #expect(parseLine("1650000000,I,history line") == .replyBody("1650000000,I,history line"))
    }

    @Test func unknownEvent() {
        #expect(parseLine(">NEED-OK:token insertion") == .unknown(">NEED-OK:token insertion"))
    }

    @Test func scrub() {
        #expect(scrubCommand("password \"Auth\" \"abc\"") == "password \"Auth\" ***")
        #expect(scrubCommand("username \"Auth\" \"u\"") == "username \"Auth\" ***")
        #expect(scrubCommand("cr-response QUJD") == "cr-response ***")
        #expect(scrubCommand("hold release") == "hold release")
    }
}
