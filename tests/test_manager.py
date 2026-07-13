import base64
import json
import os
import queue
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from conector_vpn.vpn import manager as m

FAKE = str(Path(__file__).resolve().parent / "fake_mgmt_server.py")
TIMEOUT = 20


class Harness:
    def __init__(self, scenario):
        self.events = queue.Queue()
        self.tmp = tempfile.mkdtemp(prefix="cvpn")
        self.transcript_path = os.path.join(self.tmp, "transcript.jsonl")
        self.profile = os.path.join(self.tmp, "perfil.ovpn")
        with open(self.profile, "w") as handle:
            handle.write("client\nremote vpn.example.com 1194\nauth-user-pass\n")

        def spawn(socket_path, profile_path):
            return subprocess.Popen(
                [sys.executable, FAKE,
                 "--socket", socket_path,
                 "--scenario", scenario,
                 "--transcript", self.transcript_path]
            )

        self.manager = m.VpnManager(
            events_cb=self.events.put,
            runtime_dir=os.path.join(self.tmp, "run"),
            spawn_override=spawn,
        )

    def wait_for(self, predicate, timeout=TIMEOUT):
        import time
        deadline = time.time() + timeout
        seen = []
        while time.time() < deadline:
            remaining = max(0.1, deadline - time.time())
            try:
                ev = self.events.get(timeout=remaining)
            except queue.Empty:
                break
            seen.append(ev)
            if predicate(ev):
                return ev
        raise AssertionError(
            "Evento esperado não chegou. Eventos vistos: {}".format(seen)
        )

    def transcript(self):
        entries = []
        with open(self.transcript_path, encoding="utf-8") as handle:
            for line in handle:
                entries.append(json.loads(line))
        return entries

    def commands(self):
        return [e["line"] for e in self.transcript() if e["dir"] == "in"]


def is_state(state):
    return lambda ev: isinstance(ev, m.StateChanged) and ev.state == state


class TestStaticChallenge(unittest.TestCase):
    def test_full_flow(self):
        h = Harness("sc_happy")
        h.manager.connect(h.profile, "maria", 's3nh@"esp\\ecial')

        otp_req = h.wait_for(lambda ev: isinstance(ev, m.NeedOtp))
        self.assertEqual(otp_req.kind, "static")
        self.assertTrue(otp_req.echo)
        self.assertIn("autenticador", otp_req.text)

        h.manager.submit_otp("111222")
        connected = h.wait_for(is_state(m.ConnectionState.CONNECTED))
        self.assertEqual(connected.tun_ip, "10.8.0.2")

        h.wait_for(lambda ev: isinstance(ev, m.Traffic) and ev.rx == 12345)

        h.manager.disconnect()
        exited = h.wait_for(lambda ev: isinstance(ev, m.Exited))
        self.assertTrue(exited.clean)
        self.assertFalse(h.manager.is_active)

        password_cmds = [c for c in h.commands() if c.startswith('password "Auth"')]
        self.assertEqual(len(password_cmds), 1)
        expected = "SCRV1:{}:{}".format(
            base64.b64encode('s3nh@"esp\\ecial'.encode()).decode(),
            base64.b64encode(b"111222").decode(),
        )
        self.assertIn(expected, password_cmds[0])


class TestDynamicChallenge(unittest.TestCase):
    def test_full_flow(self):
        h = Harness("crv1")
        h.manager.connect(h.profile, "maria", "senha1")

        otp_req = h.wait_for(lambda ev: isinstance(ev, m.NeedOtp))
        self.assertEqual(otp_req.kind, "dynamic")
        self.assertIn("token", otp_req.text)

        h.manager.submit_otp("222333")
        h.wait_for(is_state(m.ConnectionState.CONNECTED))
        h.manager.disconnect()
        h.wait_for(lambda ev: isinstance(ev, m.Exited))

        commands = h.commands()
        password_cmds = [c for c in commands if c.startswith('password "Auth"')]
        username_cmds = [c for c in commands if c.startswith('username "Auth"')]
        self.assertEqual(len(password_cmds), 2)
        self.assertIn('"senha1"', password_cmds[0])
        self.assertIn('"CRV1::xyzSTATE123==::222333"', password_cmds[1])
        # o usuário da resposta ao desafio vem do servidor
        self.assertIn('"user-from-server"', username_cmds[1])


class TestAuthFailure(unittest.TestCase):
    def test_plain_failure(self):
        h = Harness("auth_fail")
        h.manager.connect(h.profile, "maria", "errada")

        failed = h.wait_for(is_state(m.ConnectionState.FAILED))
        self.assertIn("Senha incorreta", failed.detail)

        exited = h.wait_for(lambda ev: isinstance(ev, m.Exited))
        self.assertFalse(exited.clean)
        self.assertIn("Senha incorreta", exited.message)


class TestPrivateKey(unittest.TestCase):
    def test_passphrase_flow(self):
        h = Harness("private_key")
        h.manager.connect(h.profile, "maria", "senha1")

        h.wait_for(lambda ev: isinstance(ev, m.NeedPassphrase))
        h.manager.submit_passphrase("chave-secreta")
        h.wait_for(is_state(m.ConnectionState.CONNECTED))
        h.manager.disconnect()
        h.wait_for(lambda ev: isinstance(ev, m.Exited))

        pk_cmds = [c for c in h.commands() if c.startswith('password "Private Key"')]
        self.assertEqual(pk_cmds, ['password "Private Key" "chave-secreta"'])


class TestCrText(unittest.TestCase):
    def test_cr_text_flow(self):
        h = Harness("cr_text")
        h.manager.connect(h.profile, "maria", "senha1")

        otp_req = h.wait_for(lambda ev: isinstance(ev, m.NeedOtp))
        self.assertEqual(otp_req.kind, "cr_text")

        h.manager.submit_otp("999888")
        h.wait_for(is_state(m.ConnectionState.CONNECTED))
        h.manager.disconnect()
        h.wait_for(lambda ev: isinstance(ev, m.Exited))

        cr_cmds = [c for c in h.commands() if c.startswith("cr-response")]
        self.assertEqual(
            cr_cmds, ["cr-response " + base64.b64encode(b"999888").decode()]
        )


class TestUnexpectedDrop(unittest.TestCase):
    def test_drop_reports_failure(self):
        h = Harness("drop")
        h.manager.connect(h.profile, "maria", "senha1")

        h.wait_for(is_state(m.ConnectionState.CONNECTED))
        exited = h.wait_for(lambda ev: isinstance(ev, m.Exited))
        self.assertFalse(exited.clean)
        self.assertIn("inesperadamente", exited.message)
        self.assertFalse(h.manager.is_active)


if __name__ == "__main__":
    unittest.main()
