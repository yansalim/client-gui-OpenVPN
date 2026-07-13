"""Persistência de configuração em ~/.config/conector-vpn/ (módulo puro)."""

from __future__ import annotations

import configparser
import os
from dataclasses import dataclass

APP_DIR_NAME = "conector-vpn"
_SECTION = "conector-vpn"


def config_dir() -> str:
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(base, APP_DIR_NAME)


def config_path() -> str:
    return os.path.join(config_dir(), "config.ini")


def profiles_dir() -> str:
    return os.path.join(config_dir(), "profiles")


@dataclass
class AppConfig:
    profile_path: str = ""
    profile_name: str = ""
    username: str = ""
    remember_password: bool = False


def load(path: str = None) -> AppConfig:
    path = path or config_path()
    cfg = AppConfig()
    parser = configparser.ConfigParser(interpolation=None)
    try:
        parser.read(path, encoding="utf-8")
    except (configparser.Error, OSError):
        return cfg
    if not parser.has_section(_SECTION):
        return cfg
    section = parser[_SECTION]
    cfg.profile_path = section.get("profile_path", "")
    cfg.profile_name = section.get("profile_name", "")
    cfg.username = section.get("username", "")
    cfg.remember_password = section.getboolean("remember_password", fallback=False)
    return cfg


def save(cfg: AppConfig, path: str = None) -> None:
    path = path or config_path()
    directory = os.path.dirname(path)
    os.makedirs(directory, mode=0o700, exist_ok=True)
    parser = configparser.ConfigParser(interpolation=None)
    parser[_SECTION] = {
        "profile_path": cfg.profile_path,
        "profile_name": cfg.profile_name,
        "username": cfg.username,
        "remember_password": "true" if cfg.remember_password else "false",
    }
    tmp_path = path + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as handle:
        parser.write(handle)
    os.chmod(tmp_path, 0o600)
    os.replace(tmp_path, path)
