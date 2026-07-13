"""Inspeção e importação de perfis .ovpn (módulo puro, sem GTK)."""

from __future__ import annotations

import os
import re
import shutil
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

# Diretivas cujo argumento referencia um arquivo externo. Se alguma delas
# aparecer com argumento (fora de bloco inline <tag>...</tag>), o perfil
# depende de arquivos vizinhos e NÃO deve ser copiado para longe deles.
EXTERNAL_FILE_DIRECTIVES = (
    "ca",
    "cert",
    "key",
    "tls-auth",
    "tls-crypt",
    "tls-crypt-v2",
    "pkcs12",
    "extra-certs",
    "dh",
    "crl-verify",
    "secret",
)

_RE_BLOCK_OPEN = re.compile(r"^<([A-Za-z0-9-]+)>\s*$")
_RE_BLOCK_CLOSE = re.compile(r"^</([A-Za-z0-9-]+)>\s*$")


@dataclass
class ProfileInfo:
    path: str
    name: str
    remote_host: str = ""
    remote_port: str = ""
    has_auth_user_pass: bool = False
    auth_user_pass_file: Optional[str] = None
    has_static_challenge: bool = False
    external_refs: List[Tuple[str, str]] = field(default_factory=list)

    @property
    def self_contained(self) -> bool:
        return not self.external_refs and self.auth_user_pass_file is None


@dataclass
class ImportResult:
    stored_path: str
    info: ProfileInfo
    copied: bool
    warnings: List[str] = field(default_factory=list)


def _split_directive(line: str):
    """Separa diretiva e argumentos, respeitando aspas simples/duplas."""
    tokens = []
    current = ""
    quote = None
    for ch in line:
        if quote:
            if ch == quote:
                quote = None
            else:
                current += ch
        elif ch in ("'", '"'):
            quote = ch
        elif ch in (" ", "\t"):
            if current:
                tokens.append(current)
                current = ""
        else:
            current += ch
    if current:
        tokens.append(current)
    return tokens


def inspect_ovpn(path: str) -> ProfileInfo:
    info = ProfileInfo(path=os.path.abspath(path), name=os.path.basename(path))
    in_block = None

    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for raw in handle:
            line = raw.strip()
            if not line:
                continue

            if in_block:
                match = _RE_BLOCK_CLOSE.match(line)
                if match and match.group(1) == in_block:
                    in_block = None
                continue

            match = _RE_BLOCK_OPEN.match(line)
            if match:
                in_block = match.group(1)
                continue

            if line.startswith("#") or line.startswith(";"):
                continue

            tokens = _split_directive(line)
            if not tokens:
                continue
            directive = tokens[0].lower()
            args = tokens[1:]

            if directive == "remote" and args:
                if not info.remote_host:
                    info.remote_host = args[0]
                    if len(args) > 1:
                        info.remote_port = args[1]
            elif directive == "auth-user-pass":
                info.has_auth_user_pass = True
                if args:
                    info.auth_user_pass_file = args[0]
            elif directive == "static-challenge":
                info.has_static_challenge = True
            elif directive in EXTERNAL_FILE_DIRECTIVES and args:
                # "ca inline" e afins não são referências a arquivos.
                if args[0].lower() not in ("inline", "[inline]"):
                    info.external_refs.append((directive, args[0]))

    return info


def build_warnings(info: ProfileInfo) -> List[str]:
    warnings = []
    if not info.has_auth_user_pass:
        warnings.append(
            "Este perfil não pede usuário/senha (sem 'auth-user-pass'); "
            "os campos abaixo podem ser ignorados pelo OpenVPN."
        )
    if info.auth_user_pass_file:
        warnings.append(
            "O perfil aponta para um arquivo de credenciais próprio "
            "('auth-user-pass {}'); ele terá precedência sobre os campos "
            "da janela.".format(info.auth_user_pass_file)
        )
    if info.external_refs:
        refs = ", ".join(sorted({d for d, _ in info.external_refs}))
        warnings.append(
            "O perfil referencia arquivos externos ({}). Ele será usado no "
            "local original — não mova nem apague esses arquivos.".format(refs)
        )
    return warnings


def _unique_destination(dest_dir: str, name: str, source: str) -> Optional[str]:
    """Escolhe um destino livre; devolve None se um arquivo idêntico já existe."""
    base, ext = os.path.splitext(name)
    candidate = os.path.join(dest_dir, name)
    counter = 1
    while os.path.exists(candidate):
        with open(candidate, "rb") as existing, open(source, "rb") as new:
            if existing.read() == new.read():
                return None  # já importado, reutiliza
        candidate = os.path.join(dest_dir, "{}-{}{}".format(base, counter, ext))
        counter += 1
    return candidate


def import_profile(path: str, dest_dir: str) -> ImportResult:
    """Importa um perfil escolhido pelo usuário.

    Perfis autocontidos (tudo inline) são copiados para dest_dir, assim o
    app continua funcionando se o arquivo original for movido/apagado.
    Perfis com referências externas ficam no local original.
    """
    info = inspect_ovpn(path)
    warnings = build_warnings(info)

    if not info.self_contained:
        return ImportResult(stored_path=info.path, info=info, copied=False, warnings=warnings)

    os.makedirs(dest_dir, mode=0o700, exist_ok=True)
    destination = _unique_destination(dest_dir, info.name, path)
    if destination is None:
        destination = os.path.join(dest_dir, info.name)
        stored = inspect_ovpn(destination)
        stored_warnings = build_warnings(stored)
        return ImportResult(stored_path=destination, info=stored, copied=True, warnings=stored_warnings)

    shutil.copyfile(path, destination)
    os.chmod(destination, 0o600)
    stored = inspect_ovpn(destination)
    return ImportResult(stored_path=destination, info=stored, copied=True, warnings=warnings)
