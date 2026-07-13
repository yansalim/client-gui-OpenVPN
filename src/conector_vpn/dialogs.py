"""Diálogos modais flutuantes (compatíveis com libadwaita 1.1 / GTK 4.6).

Adw.MessageDialog só existe a partir do libadwaita 1.2 (Ubuntu 22.04 tem
1.1), então os diálogos são Adw.Window modais construídos à mão.
"""

from __future__ import annotations

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, Gtk  # noqa: E402


class _ModalDialog(Adw.Window):
    """Base: janela modal flutuante sobre a principal, Esc cancela."""

    def __init__(self, parent, title, on_cancel=None):
        super().__init__(
            modal=True,
            transient_for=parent,
            destroy_with_parent=True,
            default_width=380,
            resizable=False,
        )
        self._on_cancel = on_cancel
        self._done = False

        self._root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        header = Adw.HeaderBar()
        header.set_title_widget(Adw.WindowTitle(title=title, subtitle=""))
        self._root.append(header)

        self.body = Gtk.Box(
            orientation=Gtk.Orientation.VERTICAL,
            spacing=12,
            margin_top=12,
            margin_bottom=18,
            margin_start=18,
            margin_end=18,
        )
        self._root.append(self.body)
        self.set_content(self._root)

        keys = Gtk.EventControllerKey()
        keys.connect("key-pressed", self._on_key)
        self.add_controller(keys)
        self.connect("close-request", self._on_close_request)

    def _on_key(self, _controller, keyval, _keycode, _state):
        if keyval == Gdk.KEY_Escape:
            self.close()
            return True
        return False

    def _on_close_request(self, _win):
        if not self._done and self._on_cancel is not None:
            self._done = True
            self._on_cancel()
        return False

    def add_buttons(self, confirm_label, on_confirm, destructive=False):
        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12, halign=Gtk.Align.END)
        cancel = Gtk.Button(label="Cancelar")
        cancel.connect("clicked", lambda *_: self.close())
        confirm = Gtk.Button(label=confirm_label)
        confirm.add_css_class("destructive-action" if destructive else "suggested-action")
        confirm.connect("clicked", lambda *_: on_confirm())
        row.append(cancel)
        row.append(confirm)
        self.body.append(row)
        self.set_default_widget(confirm)
        return confirm

    def finish(self):
        self._done = True
        self.close()


class TwoFactorDialog(_ModalDialog):
    """Janela flutuante de 2FA: mostra o desafio do servidor e coleta o token."""

    def __init__(self, parent, text, echo, on_submit, on_cancel):
        super().__init__(parent, "Verificação em duas etapas", on_cancel=on_cancel)
        self._on_submit = on_submit

        icon = Gtk.Image.new_from_icon_name("dialog-password-symbolic")
        icon.set_pixel_size(40)
        self.body.append(icon)

        label = Gtk.Label(label=text or "Digite o código de verificação (2FA).")
        label.set_wrap(True)
        label.set_justify(Gtk.Justification.CENTER)
        self.body.append(label)

        if echo:
            self.entry = Gtk.Entry()
        else:
            self.entry = Gtk.PasswordEntry(show_peek_icon=True)
        self.entry.set_property("placeholder-text", "Código")
        self.entry.connect("activate", lambda *_: self._submit())
        self.body.append(self.entry)

        self.add_buttons("Enviar", self._submit)
        self.entry.grab_focus()

    def _submit(self):
        value = self.entry.get_text().strip()
        if not value:
            self.entry.add_css_class("error")
            return
        self.finish()
        self._on_submit(value)


class PassphraseDialog(_ModalDialog):
    def __init__(self, parent, prompt, on_submit, on_cancel):
        super().__init__(parent, "Chave privada", on_cancel=on_cancel)
        self._on_submit = on_submit

        label = Gtk.Label(label=prompt)
        label.set_wrap(True)
        self.body.append(label)

        self.entry = Gtk.PasswordEntry(show_peek_icon=True)
        self.entry.set_property("placeholder-text", "Senha da chave")
        self.entry.connect("activate", lambda *_: self._submit())
        self.body.append(self.entry)

        self.add_buttons("Enviar", self._submit)
        self.entry.grab_focus()

    def _submit(self):
        value = self.entry.get_text()
        if not value:
            self.entry.add_css_class("error")
            return
        self.finish()
        self._on_submit(value)


class GenericCredentialsDialog(_ModalDialog):
    """Credenciais extras pedidas pelo OpenVPN (ex.: HTTP Proxy)."""

    def __init__(self, parent, kind, on_submit, on_cancel):
        super().__init__(parent, "Credenciais: {}".format(kind), on_cancel=on_cancel)
        self._on_submit = on_submit

        self.user_entry = Gtk.Entry()
        self.user_entry.set_property("placeholder-text", "Usuário")
        self.body.append(self.user_entry)

        self.pass_entry = Gtk.PasswordEntry(show_peek_icon=True)
        self.pass_entry.set_property("placeholder-text", "Senha")
        self.pass_entry.connect("activate", lambda *_: self._submit())
        self.body.append(self.pass_entry)

        self.add_buttons("Enviar", self._submit)
        self.user_entry.grab_focus()

    def _submit(self):
        self.finish()
        self._on_submit(self.user_entry.get_text(), self.pass_entry.get_text())


class ConfirmDialog(_ModalDialog):
    def __init__(self, parent, title, body_text, confirm_label, on_confirm, on_cancel=None):
        super().__init__(parent, title, on_cancel=on_cancel)

        label = Gtk.Label(label=body_text)
        label.set_wrap(True)
        self.body.append(label)

        def confirm():
            self.finish()
            on_confirm()

        self.add_buttons(confirm_label, confirm, destructive=True)
