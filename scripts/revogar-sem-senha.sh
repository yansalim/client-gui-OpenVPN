#!/usr/bin/env bash
# Reverte permitir-sem-senha.sh: volta a exigir a senha do sistema para
# conectar pelo Conector VPN. Remove a regra em qualquer um dos dois
# formatos possíveis (.pkla no Ubuntu 22.04, .rules no 24.04+).
#
# Uso: sudo ./revogar-sem-senha.sh
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Execute com sudo: sudo $0" >&2
  exit 1
fi

PKLA_FILE="/etc/polkit-1/localauthority/50-local.d/50-conector-vpn-nopasswd.pkla"
RULES_FILE="/etc/polkit-1/rules.d/10-conector-vpn-nopasswd.rules"

removed=0
for f in "$PKLA_FILE" "$RULES_FILE"; do
  if [ -f "$f" ]; then
    rm -f "$f"
    echo "Regra removida: $f"
    removed=1
  fi
done

if [ "$removed" -eq 1 ]; then
  echo "O Conector VPN voltará a pedir a senha do sistema."
else
  echo "Nenhuma regra encontrada (já estava revogada)."
fi
