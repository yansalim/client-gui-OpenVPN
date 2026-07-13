"""Orquestra o processo OpenVPN e o canal de gerenciamento (módulo puro).

Topologia: a GUI escuta num socket unix dentro do diretório de runtime do
usuário e o OpenVPN (rodando como root via pkexec) conecta nela com
--management-client. Se a GUI morrer, o OpenVPN recebe SIGTERM sozinho —
nunca sobra um processo root órfão.
"""

from __future__ import annotations

import enum
import os
import socket
import subprocess
import tempfile
import threading
from dataclasses import dataclass, field
from typing import Callable, Optional

from . import protocol

DEFAULT_OPENVPN = "/usr/sbin/openvpn"
DEFAULT_PKEXEC = "/usr/bin/pkexec"
MAX_CHALLENGE_ROUNDS = 3
DISCONNECT_GRACE_SECONDS = 5.0

_STATE_DETAILS_PT = {
    "RESOLVE": "Resolvendo endereço do servidor…",
    "TCP_CONNECT": "Conectando ao servidor…",
    "WAIT": "Aguardando resposta do servidor…",
    "AUTH": "Autenticando…",
    "GET_CONFIG": "Recebendo configuração…",
    "ASSIGN_IP": "Configurando endereço…",
    "ADD_ROUTES": "Configurando rotas…",
    "AUTH_PENDING": "Aguardando autenticação adicional…",
}


class ConnectionState(enum.Enum):
    DISCONNECTED = "disconnected"
    AUTHORIZING = "authorizing"
    CONNECTING = "connecting"
    WAITING_2FA = "waiting_2fa"
    CONNECTED = "connected"
    DISCONNECTING = "disconnecting"
    FAILED = "failed"


# --------------------------- eventos para a UI ---------------------------

@dataclass
class StateChanged:
    state: ConnectionState
    detail: str = ""
    tun_ip: str = ""


@dataclass
class NeedOtp:
    text: str
    echo: bool
    kind: str  # 'static' | 'dynamic' | 'cr_text'


@dataclass
class NeedPassphrase:
    prompt: str


@dataclass
class NeedGenericCredentials:
    kind: str


@dataclass
class Log:
    line: str


@dataclass
class Traffic:
    rx: int
    tx: int


@dataclass
class Exited:
    clean: bool
    message: str


class VpnManager:
    """Uma conexão por vez. Callbacks disparam em threads internas —
    na GUI, envolva-os com GLib.idle_add."""

    def __init__(
        self,
        events_cb: Callable,
        openvpn_path: str = DEFAULT_OPENVPN,
        pkexec_path: str = DEFAULT_PKEXEC,
        runtime_dir: Optional[str] = None,
        spawn_override: Optional[Callable] = None,
    ):
        self._events_cb = events_cb
        self._openvpn_path = openvpn_path
        self._pkexec_path = pkexec_path
        self._runtime_dir = runtime_dir
        self._spawn_override = spawn_override

        self._lock = threading.RLock()
        self._send_lock = threading.Lock()
        self._proc = None
        self._listener = None
        self._conn = None
        self._socket_path = ""
        self._stop = threading.Event()
        self._disconnect_timer = None

        self._state = ConnectionState.DISCONNECTED
        self._username = ""
        self._password = ""
        self._passphrase_kind = "Private Key"
        self._pending_static = None
        self._pending_cr_text = None
        self._dynamic_challenge = None
        self._dynamic_otp = None
        self._auth_query_open = False
        self._challenge_rounds = 0
        self._aborting = False
        self._user_disconnect = False
        self._failure_message = ""
        self._last_fatal = ""

    # ------------------------------ API pública ------------------------------

    @property
    def state(self) -> ConnectionState:
        return self._state

    @property
    def is_active(self) -> bool:
        with self._lock:
            return self._proc is not None and self._proc.poll() is None

    def connect(self, profile_path: str, username: str, password: str) -> None:
        protocol.validate_credential(username)
        protocol.validate_credential(password)
        with self._lock:
            if self.is_active:
                raise RuntimeError("Já existe uma conexão em andamento.")
            self._reset()
            self._username = username
            self._password = password

            self._socket_path = self._prepare_socket_path()
            self._listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self._listener.bind(self._socket_path)
            os.chmod(self._socket_path, 0o600)
            self._listener.listen(1)
            self._listener.settimeout(0.5)

            if self._spawn_override is not None:
                self._proc = self._spawn_override(self._socket_path, profile_path)
            else:
                argv = [
                    self._pkexec_path,
                    self._openvpn_path,
                    "--config", os.path.abspath(profile_path),
                    "--management", self._socket_path, "unix",
                    "--management-client",
                    "--management-query-passwords",
                    "--management-hold",
                    "--auth-retry", "interact",
                    "--verb", "3",
                ]
                self._proc = subprocess.Popen(
                    argv,
                    cwd=os.path.dirname(os.path.abspath(profile_path)) or None,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )

        self._set_state(ConnectionState.AUTHORIZING, "Aguardando autorização do sistema…")
        threading.Thread(target=self._accept_loop, daemon=True).start()
        threading.Thread(target=self._wait_loop, daemon=True).start()

    def disconnect(self) -> None:
        with self._lock:
            if not self.is_active:
                return
            self._user_disconnect = True
            self._set_state(ConnectionState.DISCONNECTING, "Encerrando conexão…")
            if self._conn is not None:
                self._send("signal SIGTERM")
            # Se ainda não há canal (diálogo do pkexec aberto), o HOLD
            # inicial receberá SIGTERM assim que o canal abrir.
            self._disconnect_timer = threading.Timer(
                DISCONNECT_GRACE_SECONDS, self._force_close
            )
            self._disconnect_timer.daemon = True
            self._disconnect_timer.start()

    def submit_otp(self, otp: str) -> None:
        protocol.validate_credential(otp)
        with self._lock:
            if self._pending_static is not None:
                challenge_pw = protocol.scrv1_password(self._password, otp)
                self._pending_static = None
                self._answer_auth(self._username, challenge_pw)
            elif self._dynamic_challenge is not None:
                self._dynamic_otp = otp
                if self._auth_query_open:
                    self._answer_dynamic()
            elif self._pending_cr_text is not None:
                self._pending_cr_text = None
                self._send(protocol.cmd_cr_response(otp))
                self._set_state(ConnectionState.CONNECTING, "Autenticando…")

    def submit_passphrase(self, passphrase: str) -> None:
        with self._lock:
            self._send(protocol.cmd_password(self._passphrase_kind, passphrase))
            self._set_state(ConnectionState.CONNECTING, "Autenticando…")

    def submit_generic_credentials(self, kind: str, username: str, password: str) -> None:
        with self._lock:
            self._send(protocol.cmd_username(kind, username))
            self._send(protocol.cmd_password(kind, password))

    def cancel_2fa(self) -> None:
        with self._lock:
            self._aborting = True
            self._failure_message = "Conexão cancelada."
            self._pending_static = None
            self._pending_cr_text = None
            self._dynamic_challenge = None
            self._send("signal SIGTERM")

    # ------------------------------ internos ------------------------------

    def _reset(self) -> None:
        self._stop.clear()
        self._conn = None
        self._pending_static = None
        self._pending_cr_text = None
        self._dynamic_challenge = None
        self._dynamic_otp = None
        self._auth_query_open = False
        self._challenge_rounds = 0
        self._aborting = False
        self._user_disconnect = False
        self._failure_message = ""
        self._last_fatal = ""

    def _prepare_socket_path(self) -> str:
        if self._runtime_dir:
            directory = self._runtime_dir
        else:
            base = os.environ.get("XDG_RUNTIME_DIR") or tempfile.gettempdir()
            directory = os.path.join(base, "conector-vpn")
        os.makedirs(directory, mode=0o700, exist_ok=True)
        os.chmod(directory, 0o700)
        path = os.path.join(directory, "mgmt.sock")
        if os.path.exists(path):
            os.unlink(path)
        return path

    def _emit(self, event) -> None:
        try:
            self._events_cb(event)
        except Exception:
            pass

    def _set_state(self, state: ConnectionState, detail: str = "", tun_ip: str = "") -> None:
        self._state = state
        self._emit(StateChanged(state=state, detail=detail, tun_ip=tun_ip))

    def _send(self, command: str) -> None:
        with self._send_lock:
            conn = self._conn
            if conn is None:
                return
            try:
                conn.sendall((command + "\n").encode("utf-8"))
            except OSError:
                pass

    def _accept_loop(self) -> None:
        listener = self._listener
        while not self._stop.is_set():
            proc = self._proc
            if proc is None or proc.poll() is not None:
                return
            try:
                conn, _ = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with self._lock:
                self._conn = conn
            threading.Thread(target=self._reader_loop, args=(conn,), daemon=True).start()
            self._send("state on")
            self._send("log on")
            self._send("bytecount 2")
            return

    def _reader_loop(self, conn) -> None:
        try:
            stream = conn.makefile("rb")
            for raw in stream:
                line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                if not line:
                    continue
                try:
                    self._handle_event(protocol.parse_line(line))
                except Exception as exc:  # nunca derrubar a thread de leitura
                    self._emit(Log("Erro ao processar '{}': {}".format(line, exc)))
        except OSError:
            pass

    def _handle_event(self, ev) -> None:
        if isinstance(ev, protocol.Hold):
            with self._lock:
                if self._aborting or self._user_disconnect:
                    self._send("signal SIGTERM")
                else:
                    self._send("hold release")
            return

        if isinstance(ev, protocol.NeedCredentials):
            self._on_need_credentials(ev)
            return

        if isinstance(ev, protocol.NeedPassphrase):
            with self._lock:
                self._passphrase_kind = ev.kind
            self._set_state(ConnectionState.WAITING_2FA, "Aguardando senha da chave privada…")
            self._emit(NeedPassphrase(prompt="Digite a senha da chave privada ({}).".format(ev.kind)))
            return

        if isinstance(ev, protocol.VerificationFailed):
            self._on_verification_failed(ev)
            return

        if isinstance(ev, protocol.StateChange):
            self._on_state_change(ev)
            return

        if isinstance(ev, protocol.LogLine):
            if "F" in ev.flags:
                self._last_fatal = ev.text
            self._emit(Log(ev.text))
            return

        if isinstance(ev, protocol.Fatal):
            self._last_fatal = ev.text
            self._emit(Log("FATAL: " + ev.text))
            return

        if isinstance(ev, protocol.ByteCount):
            self._emit(Traffic(rx=ev.rx, tx=ev.tx))
            return

        if isinstance(ev, protocol.CrTextChallenge):
            if "R" in ev.flags:
                with self._lock:
                    self._pending_cr_text = ev
                self._set_state(ConnectionState.WAITING_2FA, "Aguardando código 2FA…")
                self._emit(NeedOtp(text=ev.text, echo=ev.echo, kind="cr_text"))
            else:
                self._emit(Log(ev.text))
            return

        if isinstance(ev, protocol.ReplyError):
            self._emit(Log("O OpenVPN recusou um comando: " + ev.text))
            return

        if isinstance(ev, protocol.ReplyBody):
            self._emit(Log(ev.text))
            return

        if isinstance(ev, protocol.Unknown):
            self._emit(Log(ev.raw))
            return
        # Info, AuthTokenPushed, ReplySuccess, ReplyEnd: silenciosos.

    def _on_need_credentials(self, ev) -> None:
        if ev.kind != "Auth":
            self._emit(NeedGenericCredentials(kind=ev.kind))
            return
        with self._lock:
            self._auth_query_open = True
            if self._dynamic_challenge is not None:
                if self._dynamic_otp is not None:
                    self._answer_dynamic()
                # senão: diálogo 2FA já está aberto, aguardando o usuário.
                return
            if ev.static is not None:
                self._pending_static = ev.static
                self._set_state(ConnectionState.WAITING_2FA, "Aguardando código 2FA…")
                self._emit(NeedOtp(text=ev.static.text, echo=ev.static.echo, kind="static"))
                return
            self._answer_auth(self._username, self._password)

    def _on_verification_failed(self, ev) -> None:
        with self._lock:
            if self._aborting or self._user_disconnect:
                return
            if ev.dynamic is not None:
                self._challenge_rounds += 1
                if self._challenge_rounds > MAX_CHALLENGE_ROUNDS:
                    self._fail("Muitas tentativas de 2FA. Conexão abortada.")
                    return
                self._dynamic_challenge = ev.dynamic
                self._dynamic_otp = None
                self._set_state(ConnectionState.WAITING_2FA, "Aguardando código 2FA…")
                self._emit(NeedOtp(text=ev.dynamic.text, echo=ev.dynamic.echo, kind="dynamic"))
                return
            message = ev.reason or "Usuário, senha ou código 2FA incorretos."
            self._fail(message)

    def _on_state_change(self, ev) -> None:
        name = ev.name
        if name == "CONNECTED":
            if ev.description == "SUCCESS":
                with self._lock:
                    self._challenge_rounds = 0
                self._set_state(ConnectionState.CONNECTED, "Conectado", tun_ip=ev.tun_ip)
            else:
                self._fail("Falha ao concluir a conexão ({}).".format(ev.description or "erro"))
        elif name == "RECONNECTING":
            detail = "Reconectando…"
            if ev.description:
                detail = "Reconectando… ({})".format(ev.description)
            self._set_state(ConnectionState.CONNECTING, detail)
        elif name == "EXITING":
            if self._user_disconnect:
                self._set_state(ConnectionState.DISCONNECTING, "Encerrando conexão…")
        elif name in _STATE_DETAILS_PT:
            if self._state not in (ConnectionState.WAITING_2FA, ConnectionState.FAILED):
                self._set_state(ConnectionState.CONNECTING, _STATE_DETAILS_PT[name])

    def _answer_auth(self, username: str, password_field: str) -> None:
        self._send(protocol.cmd_username("Auth", username))
        self._send(protocol.cmd_password("Auth", password_field))
        self._auth_query_open = False
        self._set_state(ConnectionState.CONNECTING, "Autenticando…")

    def _answer_dynamic(self) -> None:
        challenge = self._dynamic_challenge
        otp = self._dynamic_otp
        self._dynamic_challenge = None
        self._dynamic_otp = None
        username = challenge.username or self._username
        self._answer_auth(username, protocol.crv1_password(challenge.state_id, otp))

    def _fail(self, message: str) -> None:
        self._aborting = True
        if not self._failure_message:
            self._failure_message = message
        self._set_state(ConnectionState.FAILED, message)
        self._send("signal SIGTERM")

    def _force_close(self) -> None:
        with self._lock:
            proc = self._proc
            if proc is None or proc.poll() is not None:
                return
        # Em modo --management-client, fechar o canal faz o OpenVPN sair.
        self._close_channel()

    def _close_channel(self) -> None:
        with self._lock:
            conn, self._conn = self._conn, None
            listener, self._listener = self._listener, None
        for sock in (conn, listener):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    def _wait_loop(self) -> None:
        proc = self._proc
        if proc is None:
            return
        code = proc.wait()
        self._stop.set()
        if self._disconnect_timer is not None:
            self._disconnect_timer.cancel()
        self._close_channel()
        if self._socket_path and os.path.exists(self._socket_path):
            try:
                os.unlink(self._socket_path)
            except OSError:
                pass

        with self._lock:
            user_disconnect = self._user_disconnect
            failure_message = self._failure_message
            last_fatal = self._last_fatal
            self._proc = None

        if user_disconnect:
            self._set_state(ConnectionState.DISCONNECTED, "Conexão encerrada.")
            self._emit(Exited(clean=True, message="Conexão encerrada."))
        elif failure_message:
            self._set_state(ConnectionState.FAILED, failure_message)
            self._emit(Exited(clean=False, message=failure_message))
        elif code == 126:
            message = "Autorização cancelada."
            self._set_state(ConnectionState.FAILED, message)
            self._emit(Exited(clean=False, message=message))
        elif code == 127:
            message = "Autorização negada pelo sistema."
            self._set_state(ConnectionState.FAILED, message)
            self._emit(Exited(clean=False, message=message))
        elif code == 0:
            self._set_state(ConnectionState.DISCONNECTED, "Conexão encerrada.")
            self._emit(Exited(clean=True, message="Conexão encerrada."))
        else:
            message = last_fatal or "O OpenVPN encerrou inesperadamente (código {}).".format(code)
            self._set_state(ConnectionState.FAILED, message)
            self._emit(Exited(clean=False, message=message))
