#!/usr/bin/env bash
# Dispensa a senha do sistema ao iniciar conexões pelo Conector VPN.
#
# Autoriza só a ação "io.github.yansalim.conectorvpn.run-openvpn" (o
# comando /usr/sbin/openvpn lançado por este app) para um único usuário.
# Nenhuma outra ação com privilégio de root no sistema é afetada.
#
# O polkit do Ubuntu 22.04 usa o backend antigo "local authority" (.pkla);
# o do Ubuntu 24.04+ usa regras em JavaScript (.rules). Este script detecta
# qual está disponível e escreve no formato certo.
#
# Uso: sudo ./permitir-sem-senha.sh [usuario]
# (se omitido, usa o usuário que chamou o sudo)
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Execute com sudo: sudo $0 [usuario]" >&2
  exit 1
fi

TARGET_USER="${1:-${SUDO_USER:-}}"
if [ -z "$TARGET_USER" ]; then
  echo "Não foi possível detectar o usuário. Informe explicitamente:" >&2
  echo "  sudo $0 seu_usuario" >&2
  exit 1
fi

if ! id "$TARGET_USER" >/dev/null 2>&1; then
  echo "Usuário '$TARGET_USER' não existe." >&2
  exit 1
fi

ACTION_ID="io.github.yansalim.conectorvpn.run-openvpn"

# Ubuntu 22.04 (polkit 0.105) só entende .pkla; a partir do polkit que traz
# /etc/polkit-1/rules.d (Ubuntu 24.04+), regras .rules (JavaScript) são o
# mecanismo suportado — e o único, no caso do 24.04, que não tem mais
# localauthority.
if [ -d /etc/polkit-1/localauthority ] && [ ! -d /etc/polkit-1/rules.d ]; then
  MODE="pkla"
else
  MODE="rules"
fi

if [ "$MODE" = "pkla" ]; then
  RULE_DIR="/etc/polkit-1/localauthority/50-local.d"
  RULE_FILE="$RULE_DIR/50-conector-vpn-nopasswd.pkla"
  mkdir -p "$RULE_DIR"
  cat > "$RULE_FILE" <<EOF
[Conector VPN sem senha para $TARGET_USER]
Identity=unix-user:$TARGET_USER
Action=$ACTION_ID
ResultAny=yes
ResultInactive=yes
ResultActive=yes
EOF
  chmod 644 "$RULE_FILE"
else
  RULE_DIR="/etc/polkit-1/rules.d"
  RULE_FILE="$RULE_DIR/10-conector-vpn-nopasswd.rules"
  mkdir -p "$RULE_DIR"
  cat > "$RULE_FILE" <<EOF
// Gerado por permitir-sem-senha.sh (Conector VPN).
// Dispensa a senha apenas para iniciar o OpenVPN via este app, e apenas
// para o usuário '$TARGET_USER'. Para reverter: revogar-sem-senha.sh
// ou "sudo rm $RULE_FILE".
polkit.addRule(function(action, subject) {
    if (action.id == "$ACTION_ID" &&
        subject.user == "$TARGET_USER") {
        return polkit.Result.YES;
    }
});
EOF
  chmod 644 "$RULE_FILE"
fi

echo "Regra criada em $RULE_FILE (formato $MODE) para o usuário '$TARGET_USER'."
echo "O polkit recarrega a regra automaticamente em poucos segundos."
echo "O Conector VPN não vai mais pedir a senha do sistema ao conectar."
echo ""
echo "Atenção: o arquivo .ovpn escolhido roda como root (diretivas 'up'/"
echo "'script-security'); sem a senha como barreira extra, use apenas"
echo "perfis de origem confiável. Para reverter, rode revogar-sem-senha.sh."
