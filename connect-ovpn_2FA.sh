#!/bin/bash

if [ -z "$VPN_TERMINAL_OPENED" ]; then
    export VPN_TERMINAL_OPENED=1
    gnome-terminal -- bash "$0" "$@"
    exit
fi

echo "=========================================================="
echo " Iniciando OpenVPN... Digite seu Token 2FA quando solicitado."
echo "=========================================================="

# ==========================================
# SEUS DADOS
# ==========================================
USUARIO="user"
SENHA="senha"
CAMINHO_OVPN="/caminho/arquivo.ovpn"
# ==========================================

# Cria um arquivo temporário na memória RAM (escondido e seguro)
TEMP_CRED="/dev/shm/.vpn_cred_temp"
printf "%s\n%s\n" "$USUARIO" "$SENHA" > "$TEMP_CRED"
chmod 600 "$TEMP_CRED"

# Executa o OpenVPN usando as credenciais temporárias
sudo openvpn --config "$CAMINHO_OVPN" --auth-user-pass "$TEMP_CRED"

# Garante que as credenciais sumam da memória assim que o OpenVPN fechar ou falhar
rm -f "$TEMP_CRED"

echo ""
echo "Conexão encerrada. Pressione [ENTER] para fechar esta janela."
read -r
