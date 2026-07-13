#!/usr/bin/env python3
"""OpenVPN falso: conecta no socket de gerenciamento da GUI e roteiriza cenários.

Usado pelos testes (test_manager.py) e pelo modo --simulado da interface.
Comporta-se como o OpenVPN real em modo --management-client: conecta no
socket, emite eventos '>' e responde SUCCESS aos comandos recebidos.
"""

import argparse
import base64
import json
import os
import socket
import sys
import threading
import time

WATCHDOG_SECONDS = 60

STATE_ID = "xyzSTATE123=="
SERVER_USERNAME = "user-from-server"


class Fake:
    def __init__(self, sock_path, transcript_path=None):
        self.sock_path = sock_path
        self.sock = None
        self.buf = b""
        self.transcript = None
        if transcript_path:
            self.transcript = open(transcript_path, "a", buffering=1, encoding="utf-8")

    def record(self, direction, line):
        if self.transcript:
            self.transcript.write(json.dumps({"dir": direction, "line": line}) + "\n")

    def connect(self):
        deadline = time.time() + 10
        while True:
            try:
                self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.sock.connect(self.sock_path)
                return
            except OSError:
                self.sock.close()
                if time.time() > deadline:
                    sys.exit(7)
                time.sleep(0.05)

    def send(self, line):
        try:
            self.sock.sendall((line + "\r\n").encode("utf-8"))
        except OSError:
            sys.exit(0)
        self.record("out", line)

    def read_line(self):
        while b"\n" not in self.buf:
            try:
                chunk = self.sock.recv(4096)
            except socket.timeout:
                raise
            except OSError:
                return None
            if not chunk:
                return None
            self.buf += chunk
        raw, self.buf = self.buf.split(b"\n", 1)
        return raw.decode("utf-8", errors="replace").rstrip("\r")

    def wait_cmd(self, prefix):
        """Consome comandos (respondendo SUCCESS) até chegar um com o prefixo."""
        while True:
            line = self.read_line()
            if line is None:
                sys.exit(4)
            self.record("in", line)
            self.send("SUCCESS: ok")
            if line.startswith(prefix):
                return line

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass
        if self.transcript:
            self.transcript.close()


def _greeting_and_hold(f):
    f.send(">INFO:OpenVPN Management Interface Version 3 -- type 'help' for more info")
    f.send(">HOLD:Waiting for hold release:0")
    f.wait_cmd("hold release")


def _connected_states(f):
    f.send(">STATE:1000000001,WAIT,,,")
    f.send(">STATE:1000000002,AUTH,,,")
    f.send(">STATE:1000000003,GET_CONFIG,,,")
    f.send(">STATE:1000000004,ASSIGN_IP,,10.8.0.2,")
    f.send(">LOG:1000000004,I,Initialization Sequence Completed")
    f.send(">STATE:1000000005,CONNECTED,SUCCESS,10.8.0.2,203.0.113.10,1194,,")


def _finish_on_sigterm(f):
    f.wait_cmd("signal SIGTERM")
    f.send(">STATE:1000000009,EXITING,exit-with-notification,,")
    time.sleep(0.1)
    f.close()
    sys.exit(0)


def scenario_sc_happy(f, idle=False):
    _greeting_and_hold(f)
    f.send(">PASSWORD:Need 'Auth' username/password SC:1,Digite o código do seu autenticador")
    f.wait_cmd('username "Auth"')
    f.wait_cmd('password "Auth"')
    _connected_states(f)
    if idle:
        rx, tx = 1024, 2048
        f.sock.settimeout(2.0)
        while True:
            try:
                line = f.read_line()
            except socket.timeout:
                rx += 33000
                tx += 12000
                f.send(">BYTECOUNT:{},{}".format(rx, tx))
                continue
            if line is None:
                sys.exit(0)
            f.record("in", line)
            f.send("SUCCESS: ok")
            if line.startswith("signal SIGTERM"):
                f.sock.settimeout(None)
                f.send(">STATE:1000000009,EXITING,exit-with-notification,,")
                time.sleep(0.1)
                f.close()
                sys.exit(0)
    else:
        f.send(">BYTECOUNT:12345,67890")
        _finish_on_sigterm(f)


def scenario_crv1(f):
    _greeting_and_hold(f)
    f.send(">PASSWORD:Need 'Auth' username/password")
    f.wait_cmd('username "Auth"')
    f.wait_cmd('password "Auth"')
    user_b64 = base64.b64encode(SERVER_USERNAME.encode()).decode()
    f.send(
        ">PASSWORD:Verification Failed: 'Auth' "
        "['CRV1:R,E:{}:{}:Digite o token do aplicativo']".format(STATE_ID, user_b64)
    )
    f.send(">HOLD:Waiting for hold release:0")
    f.wait_cmd("hold release")
    f.send(">PASSWORD:Need 'Auth' username/password")
    f.wait_cmd('username "Auth"')
    f.wait_cmd('password "Auth"')
    _connected_states(f)
    _finish_on_sigterm(f)


def scenario_auth_fail(f):
    _greeting_and_hold(f)
    f.send(">PASSWORD:Need 'Auth' username/password")
    f.wait_cmd('username "Auth"')
    f.wait_cmd('password "Auth"')
    f.send(">PASSWORD:Verification Failed: 'Auth' ['Senha incorreta']")
    f.send(">HOLD:Waiting for hold release:0")
    f.wait_cmd("signal SIGTERM")
    f.close()
    sys.exit(0)


def scenario_private_key(f):
    _greeting_and_hold(f)
    f.send(">PASSWORD:Need 'Private Key' password")
    f.wait_cmd('password "Private Key"')
    f.send(">PASSWORD:Need 'Auth' username/password")
    f.wait_cmd('username "Auth"')
    f.wait_cmd('password "Auth"')
    _connected_states(f)
    _finish_on_sigterm(f)


def scenario_cr_text(f):
    _greeting_and_hold(f)
    f.send(">PASSWORD:Need 'Auth' username/password")
    f.wait_cmd('username "Auth"')
    f.wait_cmd('password "Auth"')
    f.send(">STATE:1000000003,AUTH_PENDING,,,")
    f.send(">INFOMSG:CR_TEXT:R,E:Digite o código do aplicativo autenticador")
    f.wait_cmd("cr-response")
    _connected_states(f)
    _finish_on_sigterm(f)


def scenario_drop(f):
    _greeting_and_hold(f)
    f.send(">PASSWORD:Need 'Auth' username/password")
    f.wait_cmd('username "Auth"')
    f.wait_cmd('password "Auth"')
    _connected_states(f)
    time.sleep(0.2)
    f.close()
    sys.exit(3)


SCENARIOS = {
    "sc_happy": scenario_sc_happy,
    "simulado": lambda f: scenario_sc_happy(f, idle=True),
    "crv1": scenario_crv1,
    "auth_fail": scenario_auth_fail,
    "private_key": scenario_private_key,
    "cr_text": scenario_cr_text,
    "drop": scenario_drop,
}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--socket", required=True)
    parser.add_argument("--scenario", default="sc_happy", choices=sorted(SCENARIOS))
    parser.add_argument("--transcript")
    args = parser.parse_args()

    watchdog = threading.Timer(WATCHDOG_SECONDS, lambda: os._exit(9))
    watchdog.daemon = True
    watchdog.start()

    fake = Fake(args.socket, args.transcript)
    fake.connect()
    SCENARIOS[args.scenario](fake)


if __name__ == "__main__":
    main()
