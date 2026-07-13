"""Parser e construtores do protocolo da interface de gerenciamento do OpenVPN.

Módulo puro (sem GTK, sem I/O): recebe linhas de texto e devolve eventos
tipados; monta os comandos de resposta com o escaping exigido pelo parser
de comandos do OpenVPN.

Referência: management-notes.txt distribuído com o OpenVPN (Management
Interface v3) e a especificação de challenge/response (SCRV1/CRV1).
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field
from typing import List, Optional


class CredentialError(ValueError):
    """Credencial contém caracteres que o protocolo (baseado em linhas) não aceita."""


# ---------------------------------------------------------------------------
# Construtores de comandos (GUI -> OpenVPN)
# ---------------------------------------------------------------------------

def validate_credential(value: str) -> str:
    if "\r" in value or "\n" in value or "\x00" in value:
        raise CredentialError(
            "Usuário, senha e token não podem conter quebras de linha."
        )
    return value


def escape_arg(value: str) -> str:
    """Escapa um argumento conforme o parser de comandos do OpenVPN.

    O parser entende apenas dois escapes dentro de aspas duplas:
    barra invertida e a própria aspa dupla.
    """
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _b64(value: str) -> str:
    return base64.b64encode(value.encode("utf-8")).decode("ascii")


def cmd_username(kind: str, username: str) -> str:
    return "username {} {}".format(escape_arg(kind), escape_arg(validate_credential(username)))


def cmd_password(kind: str, secret: str) -> str:
    return "password {} {}".format(escape_arg(kind), escape_arg(validate_credential(secret)))


def scrv1_password(password: str, otp: str) -> str:
    """Senha no formato de resposta a desafio estático (static-challenge)."""
    return "SCRV1:{}:{}".format(_b64(password), _b64(otp))


def crv1_password(state_id: str, otp: str) -> str:
    """Senha no formato de resposta a desafio dinâmico (CRV1).

    O state_id é opaco: vai de volta exatamente como veio do servidor.
    Campos de flags e usuário ficam vazios por especificação.
    """
    validate_credential(otp)
    return "CRV1::{}::{}".format(state_id, otp)


def cmd_cr_response(response: str) -> str:
    """Resposta a um desafio CR_TEXT (AUTH_PENDING, OpenVPN 2.5+)."""
    return "cr-response {}".format(_b64(response))


# ---------------------------------------------------------------------------
# Eventos (OpenVPN -> GUI)
# ---------------------------------------------------------------------------

@dataclass
class StaticChallenge:
    echo: bool
    text: str


@dataclass
class DynamicChallenge:
    flags: set  # subconjunto de {"R", "E"}
    state_id: str
    username: str  # já decodificado de base64 (ou "" se inválido)
    text: str

    @property
    def response_required(self) -> bool:
        return "R" in self.flags

    @property
    def echo(self) -> bool:
        return "E" in self.flags


@dataclass
class Hold:
    seconds: int = 0


@dataclass
class NeedCredentials:
    kind: str  # 'Auth', 'HTTP Proxy', ...
    static: Optional[StaticChallenge] = None


@dataclass
class NeedPassphrase:
    kind: str  # 'Private Key', ...


@dataclass
class VerificationFailed:
    kind: str
    reason: Optional[str] = None
    dynamic: Optional[DynamicChallenge] = None


@dataclass
class AuthTokenPushed:
    """Servidor enviou um auth-token (informativo)."""


@dataclass
class StateChange:
    timestamp: str
    name: str
    description: str
    tun_ip: str
    remote_ip: str
    extra: List[str] = field(default_factory=list)


@dataclass
class LogLine:
    timestamp: str
    flags: str
    text: str


@dataclass
class ByteCount:
    rx: int
    tx: int


@dataclass
class CrTextChallenge:
    flags: set  # subconjunto de {"R", "E"}
    text: str

    @property
    def echo(self) -> bool:
        return "E" in self.flags


@dataclass
class Info:
    text: str


@dataclass
class Fatal:
    text: str


@dataclass
class ReplySuccess:
    text: str


@dataclass
class ReplyError:
    text: str


@dataclass
class ReplyEnd:
    pass


@dataclass
class ReplyBody:
    """Linha intermediária de uma resposta multilinha (histórico etc.)."""

    text: str


@dataclass
class Unknown:
    raw: str


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------

_RE_NEED_USERPASS = re.compile(
    r"^>PASSWORD:Need '([^']+)' username/password(?: SC:(\d+),(.*))?$"
)
_RE_NEED_PASSWORD = re.compile(r"^>PASSWORD:Need '([^']+)' password$")
_RE_VERIFICATION_FAILED = re.compile(
    r"^>PASSWORD:Verification Failed: '([^']+)'(?: \['(.*)'\])?$"
)
_RE_CRV1 = re.compile(r"^CRV1:([^:]*):([^:]*):([^:]*):(.*)$", re.DOTALL)
_RE_HOLD = re.compile(r"^>HOLD:.*?(\d+)?$")


def _parse_crv1(reason: str) -> Optional[DynamicChallenge]:
    match = _RE_CRV1.match(reason)
    if not match:
        return None
    flags = set(f for f in match.group(1).split(",") if f)
    state_id = match.group(2)
    try:
        username = base64.b64decode(match.group(3)).decode("utf-8")
    except Exception:
        username = ""
    return DynamicChallenge(flags=flags, state_id=state_id, username=username, text=match.group(4))


def _parse_password_line(line: str):
    match = _RE_NEED_USERPASS.match(line)
    if match:
        kind = match.group(1)
        static = None
        if match.group(2) is not None:
            echo = bool(int(match.group(2)) & 1)
            static = StaticChallenge(echo=echo, text=match.group(3))
        return NeedCredentials(kind=kind, static=static)

    match = _RE_NEED_PASSWORD.match(line)
    if match:
        return NeedPassphrase(kind=match.group(1))

    match = _RE_VERIFICATION_FAILED.match(line)
    if match:
        reason = match.group(2)
        dynamic = _parse_crv1(reason) if reason else None
        return VerificationFailed(kind=match.group(1), reason=reason, dynamic=dynamic)

    if line.startswith(">PASSWORD:Auth-Token:"):
        return AuthTokenPushed()

    return Unknown(raw=line)


def _parse_state_line(payload: str) -> StateChange:
    parts = payload.split(",")
    while len(parts) < 5:
        parts.append("")
    return StateChange(
        timestamp=parts[0],
        name=parts[1],
        description=parts[2],
        tun_ip=parts[3],
        remote_ip=parts[4],
        extra=parts[5:],
    )


def parse_line(line: str):
    """Converte uma linha (sem terminador) num evento tipado."""
    if line.startswith(">PASSWORD:"):
        return _parse_password_line(line)

    if line.startswith(">HOLD:"):
        match = _RE_HOLD.match(line)
        seconds = 0
        if match and match.group(1):
            seconds = int(match.group(1))
        return Hold(seconds=seconds)

    if line.startswith(">STATE:"):
        return _parse_state_line(line[len(">STATE:"):])

    if line.startswith(">LOG:"):
        parts = line[len(">LOG:"):].split(",", 2)
        while len(parts) < 3:
            parts.append("")
        return LogLine(timestamp=parts[0], flags=parts[1], text=parts[2])

    if line.startswith(">BYTECOUNT:"):
        parts = line[len(">BYTECOUNT:"):].split(",")
        try:
            return ByteCount(rx=int(parts[0]), tx=int(parts[1]))
        except (ValueError, IndexError):
            return Unknown(raw=line)

    if line.startswith(">INFOMSG:CR_TEXT:"):
        payload = line[len(">INFOMSG:CR_TEXT:"):]
        parts = payload.split(":", 1)
        flags = set(f for f in parts[0].split(",") if f)
        text = parts[1] if len(parts) > 1 else ""
        return CrTextChallenge(flags=flags, text=text)

    if line.startswith(">INFO:"):
        return Info(text=line[len(">INFO:"):])

    if line.startswith(">FATAL:"):
        return Fatal(text=line[len(">FATAL:"):])

    if line.startswith(">"):
        return Unknown(raw=line)

    # Linhas sem ">" são respostas a comandos.
    if line.startswith("SUCCESS:"):
        return ReplySuccess(text=line[len("SUCCESS:"):].strip())
    if line.startswith("ERROR:"):
        return ReplyError(text=line[len("ERROR:"):].strip())
    if line == "END":
        return ReplyEnd()
    return ReplyBody(text=line)


def scrub_command(command: str) -> str:
    """Versão de um comando segura para log (sem credenciais)."""
    for prefix in ("username ", "password ", "cr-response "):
        if command.startswith(prefix):
            parts = command.split(" ", 2)
            if len(parts) >= 3:
                return "{} {} ***".format(parts[0], parts[1])
            return "{} ***".format(parts[0])
    return command
