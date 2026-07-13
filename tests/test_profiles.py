import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from conector_vpn.vpn import profiles

INLINE_PROFILE = """\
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

EXTERNAL_PROFILE = """\
client
remote 10.0.0.1
ca ca.crt
cert cliente.crt
key cliente.key
auth-user-pass
"""

NO_AUTH_PROFILE = """\
client
remote vpn.example.com 443 tcp
<ca>
x
</ca>
"""

CRED_FILE_PROFILE = """\
client
remote vpn.example.com
auth-user-pass /etc/openvpn/creds.txt
<ca>
x
</ca>
"""


class TestInspect(unittest.TestCase):
    def _write(self, content):
        handle = tempfile.NamedTemporaryFile(
            "w", suffix=".ovpn", delete=False, dir=self.tmp, encoding="utf-8"
        )
        handle.write(content)
        handle.close()
        return handle.name

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def test_inline_profile(self):
        info = profiles.inspect_ovpn(self._write(INLINE_PROFILE))
        self.assertEqual(info.remote_host, "vpn.example.com")
        self.assertEqual(info.remote_port, "1194")
        self.assertTrue(info.has_auth_user_pass)
        self.assertIsNone(info.auth_user_pass_file)
        self.assertTrue(info.has_static_challenge)
        self.assertEqual(info.external_refs, [])
        self.assertTrue(info.self_contained)

    def test_block_content_is_ignored(self):
        # "key dentro-do-bloco.key" está dentro de <ca> e não pode contar
        info = profiles.inspect_ovpn(self._write(INLINE_PROFILE))
        self.assertEqual(info.external_refs, [])

    def test_external_refs(self):
        info = profiles.inspect_ovpn(self._write(EXTERNAL_PROFILE))
        directives = {d for d, _ in info.external_refs}
        self.assertEqual(directives, {"ca", "cert", "key"})
        self.assertFalse(info.self_contained)

    def test_no_auth_user_pass(self):
        info = profiles.inspect_ovpn(self._write(NO_AUTH_PROFILE))
        self.assertFalse(info.has_auth_user_pass)
        warnings = profiles.build_warnings(info)
        self.assertTrue(any("auth-user-pass" in w for w in warnings))

    def test_cred_file_warning(self):
        info = profiles.inspect_ovpn(self._write(CRED_FILE_PROFILE))
        self.assertEqual(info.auth_user_pass_file, "/etc/openvpn/creds.txt")
        self.assertFalse(info.self_contained)
        warnings = profiles.build_warnings(info)
        self.assertTrue(any("precedência" in w for w in warnings))


class TestImport(unittest.TestCase):
    def setUp(self):
        self.src = tempfile.mkdtemp()
        self.dest = os.path.join(tempfile.mkdtemp(), "profiles")

    def _write(self, content, name="cliente.ovpn"):
        path = os.path.join(self.src, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(content)
        return path

    def test_import_copies_self_contained(self):
        result = profiles.import_profile(self._write(INLINE_PROFILE), self.dest)
        self.assertTrue(result.copied)
        self.assertTrue(result.stored_path.startswith(self.dest))
        self.assertTrue(os.path.exists(result.stored_path))
        mode = os.stat(result.stored_path).st_mode & 0o777
        self.assertEqual(mode, 0o600)

    def test_import_same_file_reuses(self):
        path = self._write(INLINE_PROFILE)
        first = profiles.import_profile(path, self.dest)
        second = profiles.import_profile(path, self.dest)
        self.assertEqual(first.stored_path, second.stored_path)
        self.assertEqual(len(os.listdir(self.dest)), 1)

    def test_import_name_collision_different_content(self):
        first = profiles.import_profile(self._write(INLINE_PROFILE), self.dest)
        other = self._write(INLINE_PROFILE.replace("1194", "443"))
        second = profiles.import_profile(other, self.dest)
        self.assertNotEqual(first.stored_path, second.stored_path)
        self.assertEqual(len(os.listdir(self.dest)), 2)

    def test_import_external_stays_in_place(self):
        path = self._write(EXTERNAL_PROFILE)
        result = profiles.import_profile(path, self.dest)
        self.assertFalse(result.copied)
        self.assertEqual(result.stored_path, os.path.abspath(path))
        self.assertFalse(os.path.exists(self.dest))
        self.assertTrue(any("arquivos externos" in w for w in result.warnings))


if __name__ == "__main__":
    unittest.main()
