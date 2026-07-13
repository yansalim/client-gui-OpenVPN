import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from conector_vpn import config


class TestConfig(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.path = os.path.join(self.tmp, "sub", "config.ini")

    def test_load_missing_returns_defaults(self):
        cfg = config.load(self.path)
        self.assertEqual(cfg.profile_path, "")
        self.assertEqual(cfg.username, "")
        self.assertFalse(cfg.remember_password)

    def test_round_trip(self):
        cfg = config.AppConfig(
            profile_path="/x/y.ovpn",
            profile_name="y.ovpn",
            username="maria",
            remember_password=True,
        )
        config.save(cfg, self.path)
        loaded = config.load(self.path)
        self.assertEqual(loaded, cfg)
        mode = os.stat(self.path).st_mode & 0o777
        self.assertEqual(mode, 0o600)

    def test_corrupt_file_tolerated(self):
        os.makedirs(os.path.dirname(self.path))
        with open(self.path, "w") as handle:
            handle.write("isto não é um ini válido [[[")
        cfg = config.load(self.path)
        self.assertEqual(cfg.username, "")

    def test_special_chars_in_values(self):
        cfg = config.AppConfig(username="user%com=estranho", profile_name="a b.ovpn")
        config.save(cfg, self.path)
        self.assertEqual(config.load(self.path).username, "user%com=estranho")


if __name__ == "__main__":
    unittest.main()
