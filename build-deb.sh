#!/usr/bin/env bash
# Constrói o .deb dentro de um container Ubuntu (funciona em macOS/Linux).
# Saída: ./dist/conector-vpn_<versão>_all.deb
#
# Uso:
#   ./build-deb.sh                 # build + lintian + validadores
#   SKIP_INSTALL_TEST=1 ./build-deb.sh   # pula o teste de instalação (mais rápido)
#   IMAGE=ubuntu:24.04 ./build-deb.sh    # build/testes noutra versão do Ubuntu
set -euo pipefail
cd "$(dirname "$0")"

IMAGE="${IMAGE:-ubuntu:22.04}"
SKIP_INSTALL_TEST="${SKIP_INSTALL_TEST:-0}"

echo "==> Construindo o pacote em ${IMAGE}…"
docker run --rm -v "$PWD":/work/src -w /work/src "$IMAGE" bash -euo pipefail -c '
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq --no-install-recommends \
    build-essential debhelper devscripts lintian desktop-file-utils libxml2-utils > /dev/null

  dpkg-buildpackage -us -uc -b > /dev/null
  mkdir -p dist
  cp /work/conector-vpn_*_all.deb dist/

  echo "==> Conteúdo do pacote:"
  dpkg-deb -c dist/conector-vpn_*_all.deb

  echo "==> desktop-file-validate:"
  desktop-file-validate data/*.desktop && echo "ok"

  echo "==> xmllint (política polkit):"
  xmllint --noout data/*.policy && echo "ok"

  echo "==> lintian:"
  lintian --fail-on error dist/conector-vpn_*_all.deb || exit 1
'

if [ "$SKIP_INSTALL_TEST" != "1" ]; then
  echo "==> Teste de instalação em container ${IMAGE} limpo (resolve dependências)…"
  docker run --rm -v "$PWD/dist":/dist "$IMAGE" bash -euo pipefail -c '
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq /dist/conector-vpn_*_all.deb > /dev/null
    test -x /usr/bin/conector-vpn
    test -f /usr/share/applications/io.github.yansalim.ConectorVPN.desktop
    test -f /usr/share/polkit-1/actions/io.github.yansalim.ConectorVPN.policy
    test -f /usr/share/icons/hicolor/scalable/apps/io.github.yansalim.ConectorVPN.svg
    python3 - <<EOF
import sys
sys.path.insert(0, "/usr/share/conector-vpn")
from conector_vpn.vpn import protocol, manager, profiles
from conector_vpn import config
print("módulos importados: ok")
EOF
    echo "==> Instalação validada."
  '
fi

echo "==> Pronto: $(ls dist/conector-vpn_*_all.deb)"
