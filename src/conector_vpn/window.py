"""Janela principal do Conector VPN."""

from __future__ import annotations

import os

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, Gio, GLib, Gtk  # noqa: E402

from . import APP_NAME, __version__, config, secrets_store  # noqa: E402
from .dialogs import (  # noqa: E402
    ConfirmDialog,
    GenericCredentialsDialog,
    PassphraseDialog,
    TwoFactorDialog,
)
from .vpn import manager as vpnmgr  # noqa: E402
from .vpn import profiles  # noqa: E402
from .vpn.protocol import CredentialError  # noqa: E402

_CSS = b"""
.drop-zone {
  border: 2px dashed alpha(currentColor, 0.35);
  border-radius: 12px;
  padding: 20px;
}
.drop-zone.drag-over {
  border-color: @accent_bg_color;
  background: alpha(@accent_bg_color, 0.08);
}
.status-title { font-weight: bold; }
.dim-label { opacity: 0.65; }
textview.log-view { font-family: monospace; font-size: 0.85em; }
"""

_MAX_LOG_LINES = 2000


def _human_bytes(count: int) -> str:
    value = float(count)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            if unit == "B":
                return "{:.0f} {}".format(value, unit)
            return "{:.1f} {}".format(value, unit)
        value /= 1024
    return "{} B".format(count)


class MainWindow(Adw.ApplicationWindow):
    def __init__(self, application, spawn_override=None):
        super().__init__(application=application, title=APP_NAME)
        self.set_default_size(440, 620)

        self.manager = vpnmgr.VpnManager(
            events_cb=lambda ev: GLib.idle_add(self._on_vpn_event, ev),
            spawn_override=spawn_override,
        )
        self._active = False
        self._profile_path = ""
        self._profile_label_text = ""
        self._pending_secret = None
        self._quit_after_disconnect = False
        self._modal = None
        self._file_dialog = None

        self._load_css()
        self._build_ui()
        self._restore_config()

    # ------------------------------- UI -------------------------------

    def _load_css(self):
        provider = Gtk.CssProvider()
        provider.load_from_data(_CSS)
        Gtk.StyleContext.add_provider_for_display(
            Gdk.Display.get_default(),
            provider,
            Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION,
        )

    def _build_ui(self):
        self.toasts = Adw.ToastOverlay()
        self.set_content(self.toasts)

        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        self.toasts.set_child(root)

        header = Adw.HeaderBar()
        header.set_title_widget(Adw.WindowTitle(title=APP_NAME, subtitle=""))
        menu = Gio.Menu()
        menu.append("Sobre o Conector VPN", "win.about")
        menu_button = Gtk.MenuButton(icon_name="open-menu-symbolic", menu_model=menu)
        header.pack_end(menu_button)
        root.append(header)

        about_action = Gio.SimpleAction.new("about", None)
        about_action.connect("activate", self._on_about)
        self.add_action(about_action)

        clamp = Adw.Clamp(maximum_size=440, tightening_threshold=380)
        clamp.set_margin_top(18)
        clamp.set_margin_bottom(18)
        clamp.set_margin_start(18)
        clamp.set_margin_end(18)
        scroller = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER, vexpand=True)
        scroller.set_child(clamp)
        root.append(scroller)

        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)
        clamp.set_child(box)

        # --- zona de arquivo (clique ou arraste) ---
        self.drop_button = Gtk.Button()
        self.drop_button.add_css_class("drop-zone")
        self.drop_button.add_css_class("flat")
        self.drop_button.connect("clicked", self._on_choose_file)

        drop_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        self.drop_icon = Gtk.Image.new_from_icon_name("folder-open-symbolic")
        self.drop_icon.set_pixel_size(34)
        self.drop_title = Gtk.Label(label="Arraste o arquivo .ovpn aqui")
        self.drop_title.add_css_class("status-title")
        self.drop_title.set_wrap(True)
        self.drop_subtitle = Gtk.Label(label="ou clique para escolher")
        self.drop_subtitle.add_css_class("dim-label")
        self.drop_subtitle.set_wrap(True)
        drop_box.append(self.drop_icon)
        drop_box.append(self.drop_title)
        drop_box.append(self.drop_subtitle)
        self.drop_button.set_child(drop_box)
        box.append(self.drop_button)

        drop_target = Gtk.DropTarget.new(Gio.File, Gdk.DragAction.COPY)
        drop_target.connect("drop", self._on_file_dropped)
        drop_target.connect("enter", self._on_drag_enter)
        drop_target.connect("leave", self._on_drag_leave)
        self.drop_button.add_controller(drop_target)

        # --- credenciais ---
        form = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        self.user_entry = Gtk.Entry()
        self.user_entry.set_property("placeholder-text", "Usuário")
        self.user_entry.connect("activate", lambda *_: self.pass_entry.grab_focus())
        form.append(self.user_entry)

        self.pass_entry = Gtk.PasswordEntry(show_peek_icon=True)
        self.pass_entry.set_property("placeholder-text", "Senha")
        self.pass_entry.connect("activate", lambda *_: self._on_action_clicked(None))
        form.append(self.pass_entry)

        self.remember_check = Gtk.CheckButton(label="Lembrar credenciais")
        if not secrets_store.available():
            self.remember_check.set_sensitive(False)
            self.remember_check.set_tooltip_text(
                "Chaveiro do sistema indisponível (gnome-keyring/libsecret)."
            )
        form.append(self.remember_check)
        box.append(form)

        self.action_button = Gtk.Button(label="Entrar")
        self.action_button.add_css_class("suggested-action")
        self.action_button.add_css_class("pill")
        self.action_button.connect("clicked", self._on_action_clicked)
        box.append(self.action_button)

        # --- status ---
        status = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        self.status_icon = Gtk.Image.new_from_icon_name("network-offline-symbolic")
        self.status_icon.set_pixel_size(28)
        self.status_spinner = Gtk.Spinner()
        self.status_spinner.set_size_request(28, 28)
        self.status_spinner.set_visible(False)

        status_labels = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        self.status_title = Gtk.Label(label="Desconectado", xalign=0)
        self.status_title.add_css_class("status-title")
        self.status_detail = Gtk.Label(label="", xalign=0)
        self.status_detail.add_css_class("dim-label")
        self.status_detail.set_wrap(True)
        self.traffic_label = Gtk.Label(label="", xalign=0)
        self.traffic_label.add_css_class("dim-label")
        status_labels.append(self.status_title)
        status_labels.append(self.status_detail)
        status_labels.append(self.traffic_label)

        status.append(self.status_icon)
        status.append(self.status_spinner)
        status.append(status_labels)
        box.append(status)

        # --- registros ---
        expander = Gtk.Expander(label="Registros")
        log_scroller = Gtk.ScrolledWindow(min_content_height=160)
        self.log_view = Gtk.TextView(editable=False, cursor_visible=False, monospace=True)
        self.log_view.add_css_class("log-view")
        self.log_view.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
        log_scroller.set_child(self.log_view)
        expander.set_child(log_scroller)
        box.append(expander)
        self._log_end_mark = self.log_view.get_buffer().create_mark(
            None, self.log_view.get_buffer().get_end_iter(), False
        )

        self.connect("close-request", self._on_close_request)

    # --------------------------- configuração ---------------------------

    def _restore_config(self):
        cfg = config.load()
        if cfg.username:
            self.user_entry.set_text(cfg.username)
        self.remember_check.set_active(cfg.remember_password and secrets_store.available())
        if cfg.profile_path:
            if os.path.exists(cfg.profile_path):
                self._set_profile(cfg.profile_path, announce_warnings=False)
                if cfg.remember_password and cfg.username and secrets_store.available():
                    secrets_store.lookup(
                        cfg.profile_path, cfg.username, self._on_password_looked_up
                    )
            else:
                self._toast("O perfil salvo não foi encontrado: {}".format(cfg.profile_path))

    def _on_password_looked_up(self, password):
        if password and not self.pass_entry.get_text():
            self.pass_entry.set_text(password)

    def _save_config(self):
        cfg = config.AppConfig(
            profile_path=self._profile_path,
            profile_name=self._profile_label_text,
            username=self.user_entry.get_text().strip(),
            remember_password=self.remember_check.get_active(),
        )
        try:
            config.save(cfg)
        except OSError as exc:
            self._toast("Não foi possível salvar a configuração: {}".format(exc))

    # ------------------------- seleção de perfil -------------------------

    def _on_choose_file(self, _button):
        dialog = Gtk.FileChooserNative.new(
            "Escolher perfil OpenVPN", self, Gtk.FileChooserAction.OPEN, "Abrir", "Cancelar"
        )
        ovpn_filter = Gtk.FileFilter()
        ovpn_filter.set_name("Perfis OpenVPN (*.ovpn, *.conf)")
        ovpn_filter.add_pattern("*.ovpn")
        ovpn_filter.add_pattern("*.conf")
        dialog.add_filter(ovpn_filter)
        dialog.connect("response", self._on_file_chosen)
        self._file_dialog = dialog  # manter referência viva
        dialog.show()

    def _on_file_chosen(self, dialog, response):
        if response == Gtk.ResponseType.ACCEPT:
            file = dialog.get_file()
            if file is not None and file.get_path():
                self._import_profile(file.get_path())
        self._file_dialog = None

    def _on_drag_enter(self, *_args):
        self.drop_button.add_css_class("drag-over")
        return Gdk.DragAction.COPY

    def _on_drag_leave(self, *_args):
        self.drop_button.remove_css_class("drag-over")

    def _on_file_dropped(self, _target, value, _x, _y):
        self.drop_button.remove_css_class("drag-over")
        if isinstance(value, Gio.File) and value.get_path():
            self._import_profile(value.get_path())
            return True
        return False

    def _import_profile(self, path):
        if not (path.endswith(".ovpn") or path.endswith(".conf")):
            self._toast("Escolha um arquivo .ovpn ou .conf.")
            return
        try:
            result = profiles.import_profile(path, config.profiles_dir())
        except OSError as exc:
            self._toast("Não foi possível ler o arquivo: {}".format(exc))
            return
        self._profile_path = result.stored_path
        self._update_profile_labels(result.info)
        for warning in result.warnings:
            self._toast(warning)
        self._save_config()

    def _set_profile(self, path, announce_warnings=True):
        try:
            info = profiles.inspect_ovpn(path)
        except OSError as exc:
            self._toast("Não foi possível ler o perfil: {}".format(exc))
            return
        self._profile_path = path
        self._update_profile_labels(info)
        if announce_warnings:
            for warning in profiles.build_warnings(info):
                self._toast(warning)

    def _update_profile_labels(self, info):
        self._profile_label_text = info.name
        self.drop_icon.set_from_icon_name("network-vpn-symbolic")
        self.drop_title.set_label(info.name)
        subtitle = "Servidor: {}".format(info.remote_host) if info.remote_host else info.path
        self.drop_subtitle.set_label(subtitle)

    # ---------------------------- conectar ----------------------------

    def _on_action_clicked(self, _button):
        if self._active:
            self.manager.disconnect()
            return

        if not self._profile_path:
            self._toast("Selecione ou arraste um arquivo .ovpn primeiro.")
            return
        if not os.path.exists(self._profile_path):
            self._toast("O arquivo do perfil não existe mais.")
            return
        username = self.user_entry.get_text().strip()
        password = self.pass_entry.get_text()
        if not username or not password:
            self._toast("Preencha usuário e senha.")
            return

        self._save_config()
        if self.remember_check.get_active() and secrets_store.available():
            self._pending_secret = (username, password)
        else:
            self._pending_secret = None
            if secrets_store.available():
                secrets_store.clear(self._profile_path, username)

        try:
            self.manager.connect(self._profile_path, username, password)
        except (CredentialError, RuntimeError, OSError) as exc:
            self._toast(str(exc))
            return

        self._active = True
        self._set_form_sensitive(False)
        self.action_button.set_label("Cancelar")
        self.action_button.remove_css_class("suggested-action")
        self.action_button.add_css_class("destructive-action")
        self._clear_log()

    def _set_form_sensitive(self, sensitive):
        for widget in (self.drop_button, self.user_entry, self.pass_entry, self.remember_check):
            widget.set_sensitive(sensitive)
        if not sensitive or secrets_store.available():
            self.remember_check.set_sensitive(sensitive and secrets_store.available())

    # ------------------------ eventos do manager ------------------------

    def _on_vpn_event(self, ev):
        if isinstance(ev, vpnmgr.StateChanged):
            self._render_state(ev)
        elif isinstance(ev, vpnmgr.NeedOtp):
            self._open_modal(
                TwoFactorDialog(
                    self, ev.text, ev.echo,
                    on_submit=self.manager.submit_otp,
                    on_cancel=self.manager.cancel_2fa,
                )
            )
        elif isinstance(ev, vpnmgr.NeedPassphrase):
            self._open_modal(
                PassphraseDialog(
                    self, ev.prompt,
                    on_submit=self.manager.submit_passphrase,
                    on_cancel=self.manager.cancel_2fa,
                )
            )
        elif isinstance(ev, vpnmgr.NeedGenericCredentials):
            kind = ev.kind
            self._open_modal(
                GenericCredentialsDialog(
                    self, kind,
                    on_submit=lambda u, p: self.manager.submit_generic_credentials(kind, u, p),
                    on_cancel=self.manager.cancel_2fa,
                )
            )
        elif isinstance(ev, vpnmgr.Log):
            self._append_log(ev.line)
        elif isinstance(ev, vpnmgr.Traffic):
            self.traffic_label.set_label(
                "↓ {}  •  ↑ {}".format(_human_bytes(ev.rx), _human_bytes(ev.tx))
            )
        elif isinstance(ev, vpnmgr.Exited):
            self._on_exited(ev)
        return False  # idle_add: não repetir

    def _render_state(self, ev):
        state = ev.state
        spinner_states = {
            vpnmgr.ConnectionState.AUTHORIZING,
            vpnmgr.ConnectionState.CONNECTING,
            vpnmgr.ConnectionState.WAITING_2FA,
            vpnmgr.ConnectionState.DISCONNECTING,
        }
        titles = {
            vpnmgr.ConnectionState.DISCONNECTED: "Desconectado",
            vpnmgr.ConnectionState.AUTHORIZING: "Autorizando…",
            vpnmgr.ConnectionState.CONNECTING: "Conectando…",
            vpnmgr.ConnectionState.WAITING_2FA: "Aguardando código 2FA…",
            vpnmgr.ConnectionState.CONNECTED: "Conectado",
            vpnmgr.ConnectionState.DISCONNECTING: "Encerrando…",
            vpnmgr.ConnectionState.FAILED: "Falha na conexão",
        }
        self.status_title.set_label(titles.get(state, str(state)))

        detail = ev.detail
        if detail == titles.get(state):
            detail = ""
        if state == vpnmgr.ConnectionState.CONNECTED and ev.tun_ip:
            detail = "IP: {}".format(ev.tun_ip)
        self.status_detail.set_label(detail or "")
        if state != vpnmgr.ConnectionState.CONNECTED:
            self.traffic_label.set_label("")

        show_spinner = state in spinner_states
        self.status_spinner.set_visible(show_spinner)
        self.status_spinner.set_spinning(show_spinner)
        self.status_icon.set_visible(not show_spinner)
        if state == vpnmgr.ConnectionState.CONNECTED:
            self.status_icon.set_from_icon_name("network-vpn-symbolic")
            self.action_button.set_label("Desconectar")
        elif state == vpnmgr.ConnectionState.FAILED:
            self.status_icon.set_from_icon_name("dialog-error-symbolic")
            if ev.detail:
                self._toast(ev.detail)
        else:
            self.status_icon.set_from_icon_name("network-offline-symbolic")

        if state == vpnmgr.ConnectionState.CONNECTED and self._pending_secret:
            username, password = self._pending_secret
            self._pending_secret = None
            secrets_store.store(self._profile_path, username, password)

    def _on_exited(self, ev):
        self._active = False
        self._pending_secret = None
        if self._modal is not None:
            self._modal.finish()
            self._modal = None
        self._set_form_sensitive(True)
        self.action_button.set_label("Entrar")
        self.action_button.remove_css_class("destructive-action")
        self.action_button.add_css_class("suggested-action")
        if ev.clean:
            self.status_title.set_label("Desconectado")
            self.status_icon.set_from_icon_name("network-offline-symbolic")
            self.status_detail.set_label("")
        if self._quit_after_disconnect:
            self.get_application().quit()

    def _open_modal(self, dialog):
        if self._modal is not None:
            self._modal.finish()
        self._modal = dialog
        dialog.connect("close-request", self._on_modal_closed)
        dialog.present()

    def _on_modal_closed(self, dialog):
        if self._modal is dialog:
            self._modal = None
        return False

    # ------------------------------ misc ------------------------------

    def _toast(self, message):
        self.toasts.add_toast(Adw.Toast.new(message))

    def _clear_log(self):
        buffer = self.log_view.get_buffer()
        buffer.set_text("")

    def _append_log(self, line):
        buffer = self.log_view.get_buffer()
        buffer.insert(buffer.get_end_iter(), line + "\n")
        count = buffer.get_line_count()
        if count > _MAX_LOG_LINES:
            start = buffer.get_start_iter()
            cut = buffer.get_iter_at_line(count - _MAX_LOG_LINES)
            if isinstance(cut, tuple):  # PyGObject >= 3.42 devolve (ok, iter)
                cut = cut[1]
            buffer.delete(start, cut)
        buffer.move_mark(self._log_end_mark, buffer.get_end_iter())
        self.log_view.scroll_mark_onscreen(self._log_end_mark)

    def _on_close_request(self, _win):
        if not self._active:
            return False
        ConfirmDialog(
            self,
            "Desconectar e sair?",
            "A VPN ainda está conectada. Sair do aplicativo vai encerrar a conexão.",
            "Desconectar e sair",
            on_confirm=self._disconnect_and_quit,
        ).present()
        return True

    def _disconnect_and_quit(self):
        self._quit_after_disconnect = True
        self.manager.disconnect()
        GLib.timeout_add_seconds(8, self._force_quit)

    def _force_quit(self):
        self.get_application().quit()
        return False

    def _on_about(self, _action, _param):
        about = Gtk.AboutDialog(
            transient_for=self,
            modal=True,
            program_name=APP_NAME,
            version=__version__,
            comments="Cliente gráfico OpenVPN com suporte a 2FA",
            license_type=Gtk.License.MIT_X11,
            website="https://github.com/yansalim/client-gui-OpenVPN",
            logo_icon_name="io.github.yansalim.ConectorVPN",
        )
        about.present()
