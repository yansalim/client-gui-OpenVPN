"""Ponto de entrada do Conector VPN."""

from __future__ import annotations

import os
import subprocess
import sys


def _find_fake_server():
    """Localiza tests/fake_mgmt_server.py quando rodando a partir do repositório."""
    here = os.path.dirname(os.path.abspath(__file__))
    candidate = os.path.normpath(os.path.join(here, "..", "..", "tests", "fake_mgmt_server.py"))
    return candidate if os.path.exists(candidate) else None


def _make_simulated_spawn():
    fake = _find_fake_server()
    if fake is None:
        print(
            "--simulado requer o repositório do projeto (tests/fake_mgmt_server.py).",
            file=sys.stderr,
        )
        sys.exit(1)
    scenario = os.environ.get("CONECTOR_VPN_CENARIO", "simulado")

    def spawn(socket_path, _profile_path):
        return subprocess.Popen(
            [sys.executable, fake, "--socket", socket_path, "--scenario", scenario]
        )

    return spawn


def main(argv=None):
    argv = list(sys.argv if argv is None else argv)
    spawn_override = None
    if "--simulado" in argv:
        argv.remove("--simulado")
        spawn_override = _make_simulated_spawn()

    import gi

    gi.require_version("Gtk", "4.0")
    gi.require_version("Adw", "1")
    from gi.repository import Adw, Gio

    from . import APP_ID
    from .window import MainWindow

    class ConectorVpnApp(Adw.Application):
        def __init__(self):
            super().__init__(
                application_id=APP_ID, flags=Gio.ApplicationFlags.HANDLES_OPEN
            )
            self.window = None

        def _ensure_window(self):
            if self.window is None:
                self.window = MainWindow(application=self, spawn_override=spawn_override)
            return self.window

        def do_activate(self):
            self._ensure_window().present()

        def do_open(self, files, _n_files, _hint):
            window = self._ensure_window()
            window.present()
            if files:
                path = files[0].get_path()
                if path:
                    window._import_profile(path)

    return ConectorVpnApp().run(argv)


if __name__ == "__main__":
    sys.exit(main())
