import base64
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from conector_vpn.vpn import protocol as p


class TestEscaping(unittest.TestCase):
    def test_simple(self):
        self.assertEqual(p.escape_arg("abc"), '"abc"')

    def test_quotes_and_backslashes(self):
        self.assertEqual(p.escape_arg('a"b\\c'), '"a\\"b\\\\c"')

    def test_spaces_kept(self):
        self.assertEqual(p.escape_arg("a b"), '"a b"')

    def test_credential_rejects_newline(self):
        with self.assertRaises(p.CredentialError):
            p.validate_credential("abc\ndef")
        with self.assertRaises(p.CredentialError):
            p.validate_credential("abc\rdef")
        with self.assertRaises(p.CredentialError):
            p.validate_credential("abc\x00def")

    def test_cmd_builders(self):
        self.assertEqual(p.cmd_username("Auth", "user"), 'username "Auth" "user"')
        self.assertEqual(
            p.cmd_password("Auth", 'pa"ss\\word'),
            'password "Auth" "pa\\"ss\\\\word"',
        )


class TestChallengeBuilders(unittest.TestCase):
    def test_scrv1_exact_base64(self):
        out = p.scrv1_password("senha", "123456")
        prefix, b64pass, b64otp = out.split(":")
        self.assertEqual(prefix, "SCRV1")
        self.assertEqual(base64.b64decode(b64pass).decode(), "senha")
        self.assertEqual(base64.b64decode(b64otp).decode(), "123456")

    def test_scrv1_unicode(self):
        out = p.scrv1_password("çãü", "tok")
        b64pass = out.split(":")[1]
        self.assertEqual(base64.b64decode(b64pass).decode("utf-8"), "çãü")

    def test_crv1_opaque_state(self):
        self.assertEqual(
            p.crv1_password("st/4t3+id==", "654321"),
            "CRV1::st/4t3+id==::654321",
        )

    def test_cr_response(self):
        self.assertEqual(
            p.cmd_cr_response("123456"),
            "cr-response " + base64.b64encode(b"123456").decode(),
        )


class TestParsePassword(unittest.TestCase):
    def test_need_auth_plain(self):
        ev = p.parse_line(">PASSWORD:Need 'Auth' username/password")
        self.assertIsInstance(ev, p.NeedCredentials)
        self.assertEqual(ev.kind, "Auth")
        self.assertIsNone(ev.static)

    def test_need_auth_static_challenge_with_commas(self):
        ev = p.parse_line(
            ">PASSWORD:Need 'Auth' username/password SC:1,Digite o token, por favor"
        )
        self.assertIsInstance(ev, p.NeedCredentials)
        self.assertTrue(ev.static.echo)
        self.assertEqual(ev.static.text, "Digite o token, por favor")

    def test_need_auth_static_challenge_no_echo(self):
        ev = p.parse_line(">PASSWORD:Need 'Auth' username/password SC:0,Token")
        self.assertFalse(ev.static.echo)

    def test_need_private_key(self):
        ev = p.parse_line(">PASSWORD:Need 'Private Key' password")
        self.assertIsInstance(ev, p.NeedPassphrase)
        self.assertEqual(ev.kind, "Private Key")

    def test_need_http_proxy(self):
        ev = p.parse_line(">PASSWORD:Need 'HTTP Proxy' username/password")
        self.assertIsInstance(ev, p.NeedCredentials)
        self.assertEqual(ev.kind, "HTTP Proxy")

    def test_verification_failed_plain(self):
        ev = p.parse_line(">PASSWORD:Verification Failed: 'Auth'")
        self.assertIsInstance(ev, p.VerificationFailed)
        self.assertIsNone(ev.reason)
        self.assertIsNone(ev.dynamic)

    def test_verification_failed_with_reason(self):
        ev = p.parse_line(">PASSWORD:Verification Failed: 'Auth' ['Conta bloqueada']")
        self.assertEqual(ev.reason, "Conta bloqueada")
        self.assertIsNone(ev.dynamic)

    def test_verification_failed_crv1_with_colons_in_text(self):
        user_b64 = base64.b64encode(b"user").decode()
        line = (
            ">PASSWORD:Verification Failed: 'Auth' "
            "['CRV1:R,E:stateid123:{}:Digite: o token: agora']".format(user_b64)
        )
        ev = p.parse_line(line)
        self.assertIsInstance(ev, p.VerificationFailed)
        ch = ev.dynamic
        self.assertEqual(ch.flags, {"R", "E"})
        self.assertEqual(ch.state_id, "stateid123")
        self.assertEqual(ch.username, "user")
        self.assertEqual(ch.text, "Digite: o token: agora")
        self.assertTrue(ch.response_required)
        self.assertTrue(ch.echo)

    def test_crv1_invalid_username_base64(self):
        line = ">PASSWORD:Verification Failed: 'Auth' ['CRV1:R:sid:!!!:txt']"
        ev = p.parse_line(line)
        self.assertEqual(ev.dynamic.username, "")

    def test_auth_token_pushed(self):
        ev = p.parse_line(">PASSWORD:Auth-Token:tok123")
        self.assertIsInstance(ev, p.AuthTokenPushed)


class TestParseOthers(unittest.TestCase):
    def test_hold(self):
        ev = p.parse_line(">HOLD:Waiting for hold release:0")
        self.assertIsInstance(ev, p.Hold)

    def test_state_connected_8_fields(self):
        ev = p.parse_line(
            ">STATE:1650000000,CONNECTED,SUCCESS,10.8.0.2,203.0.113.10,1194,,"
        )
        self.assertIsInstance(ev, p.StateChange)
        self.assertEqual(ev.name, "CONNECTED")
        self.assertEqual(ev.description, "SUCCESS")
        self.assertEqual(ev.tun_ip, "10.8.0.2")
        self.assertEqual(ev.remote_ip, "203.0.113.10")

    def test_state_short_line_24_style(self):
        ev = p.parse_line(">STATE:1650000000,WAIT,,,")
        self.assertEqual(ev.name, "WAIT")
        self.assertEqual(ev.tun_ip, "")

    def test_state_very_short(self):
        ev = p.parse_line(">STATE:1650000000,RECONNECTING,ping-restart")
        self.assertEqual(ev.name, "RECONNECTING")
        self.assertEqual(ev.description, "ping-restart")

    def test_state_ipv6_extra_field(self):
        ev = p.parse_line(
            ">STATE:1,CONNECTED,SUCCESS,10.8.0.2,1.2.3.4,1194,10.0.0.5,53211,fd00::2"
        )
        self.assertIn("fd00::2", ev.extra)

    def test_log(self):
        ev = p.parse_line(">LOG:1650000000,I,Init sequence, completed")
        self.assertIsInstance(ev, p.LogLine)
        self.assertEqual(ev.flags, "I")
        self.assertEqual(ev.text, "Init sequence, completed")

    def test_bytecount(self):
        ev = p.parse_line(">BYTECOUNT:1024,2048")
        self.assertEqual((ev.rx, ev.tx), (1024, 2048))

    def test_cr_text(self):
        ev = p.parse_line(">INFOMSG:CR_TEXT:R,E:Digite o código: agora")
        self.assertIsInstance(ev, p.CrTextChallenge)
        self.assertEqual(ev.flags, {"R", "E"})
        self.assertTrue(ev.echo)
        self.assertEqual(ev.text, "Digite o código: agora")

    def test_info_and_fatal(self):
        self.assertIsInstance(p.parse_line(">INFO:OpenVPN Management Interface Version 3"), p.Info)
        ev = p.parse_line(">FATAL:Cannot open TUN/TAP dev")
        self.assertIsInstance(ev, p.Fatal)
        self.assertEqual(ev.text, "Cannot open TUN/TAP dev")

    def test_replies(self):
        self.assertIsInstance(p.parse_line("SUCCESS: hold release succeeded"), p.ReplySuccess)
        self.assertIsInstance(p.parse_line("ERROR: bad command"), p.ReplyError)
        self.assertIsInstance(p.parse_line("END"), p.ReplyEnd)
        self.assertIsInstance(p.parse_line("1650000000,I,history line"), p.ReplyBody)

    def test_unknown_event(self):
        self.assertIsInstance(p.parse_line(">NEED-OK:token insertion"), p.Unknown)

    def test_scrub(self):
        self.assertEqual(p.scrub_command('password "Auth" "abc"'), 'password "Auth" ***')
        self.assertEqual(p.scrub_command('username "Auth" "u"'), 'username "Auth" ***')
        self.assertEqual(p.scrub_command("cr-response QUJD"), "cr-response ***")
        self.assertEqual(p.scrub_command("hold release"), "hold release")


if __name__ == "__main__":
    unittest.main()
