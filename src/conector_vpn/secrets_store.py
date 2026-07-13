"""Senha no chaveiro do sistema (GNOME Keyring) via libsecret.

Todas as operações são assíncronas; os callbacks chegam no loop principal
do GLib. Se o libsecret não estiver disponível (ex.: durante desenvolvimento
fora do Linux), available() devolve False e o app segue sem lembrar senha.
"""

from __future__ import annotations

from . import APP_ID

_secret_module = None
_checked = False


def _secret():
    global _secret_module, _checked
    if not _checked:
        _checked = True
        try:
            import gi

            gi.require_version("Secret", "1")
            from gi.repository import Secret

            _secret_module = Secret
        except (ImportError, ValueError):
            _secret_module = None
    return _secret_module


def available() -> bool:
    return _secret() is not None


def _schema(Secret):
    return Secret.Schema.new(
        APP_ID,
        Secret.SchemaFlags.NONE,
        {
            "profile": Secret.SchemaAttributeType.STRING,
            "username": Secret.SchemaAttributeType.STRING,
        },
    )


def _attrs(profile: str, username: str) -> dict:
    return {"profile": profile, "username": username}


def store(profile: str, username: str, password: str, callback=None) -> None:
    Secret = _secret()
    if Secret is None:
        if callback:
            callback(False)
        return

    def on_done(_source, result):
        try:
            ok = Secret.password_store_finish(result)
        except Exception:
            ok = False
        if callback:
            callback(bool(ok))

    Secret.password_store(
        _schema(Secret),
        _attrs(profile, username),
        Secret.COLLECTION_DEFAULT,
        "Conector VPN — {}".format(username),
        password,
        None,
        on_done,
    )


def lookup(profile: str, username: str, callback) -> None:
    Secret = _secret()
    if Secret is None:
        callback(None)
        return

    def on_done(_source, result):
        try:
            password = Secret.password_lookup_finish(result)
        except Exception:
            password = None
        callback(password)

    Secret.password_lookup(_schema(Secret), _attrs(profile, username), None, on_done)


def clear(profile: str, username: str, callback=None) -> None:
    Secret = _secret()
    if Secret is None:
        if callback:
            callback(False)
        return

    def on_done(_source, result):
        try:
            ok = Secret.password_clear_finish(result)
        except Exception:
            ok = False
        if callback:
            callback(bool(ok))

    Secret.password_clear(_schema(Secret), _attrs(profile, username), None, on_done)
