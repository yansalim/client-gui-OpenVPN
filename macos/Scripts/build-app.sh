#!/usr/bin/env bash
# Constrói o Conector VPN nativo (Swift/SwiftUI) como um .app de verdade e
# empacota num .dmg — tudo por linha de comando, sem precisar do Xcode.
#
# Uso:
#   ./Scripts/build-app.sh              # gera dist/ConectorVPN.app e dist/ConectorVPN-<versão>.dmg
#   SKIP_DMG=1 ./Scripts/build-app.sh   # só monta o .app, pula o .dmg
#
# Assinatura: ad-hoc (codesign --sign -), sem conta Apple Developer paga.
# Na primeira abertura o Gatekeeper vai avisar "desenvolvedor não
# identificado" — clique com o botão direito no app e escolha "Abrir".
set -euo pipefail
cd "$(dirname "$0")/.."   # .../macos

APP_NAME="Conector VPN"
BUNDLE_ID="io.github.yansalim.ConectorVPN"
EXECUTABLE_NAME="ConectorVPN"
VERSION="$(grep -A1 CFBundleShortVersionString Resources/Info.plist | tail -1 | sed -E 's/.*<string>(.*)<\/string>.*/\1/')"

DIST_DIR="dist"
APP_BUNDLE="$DIST_DIR/${EXECUTABLE_NAME}.app"
ICON_SVG="../data/icons/${BUNDLE_ID}.svg"

echo "==> Compilando (release)…"
swift build -c release
BIN_PATH="$(swift build -c release --show-bin-path)/${EXECUTABLE_NAME}"

echo "==> Montando ${APP_BUNDLE}…"
rm -rf "$APP_BUNDLE"
mkdir -p "$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/Resources"
cp "$BIN_PATH" "$APP_BUNDLE/Contents/MacOS/$EXECUTABLE_NAME"
cp Resources/Info.plist "$APP_BUNDLE/Contents/Info.plist"
printf 'APPL????' > "$APP_BUNDLE/Contents/PkgInfo"

echo "==> Gerando ícone (.icns a partir do SVG, renderizado direto em cada tamanho)…"
ICONSET="$DIST_DIR/AppIcon.iconset"
rm -rf "$ICONSET"
mkdir -p "$ICONSET"
render() { # render <arquivo> <pixels>
  sips -s format png -z "$2" "$2" "$ICON_SVG" --out "$ICONSET/$1" > /dev/null
}
render icon_16x16.png 16
render icon_16x16@2x.png 32
render icon_32x32.png 32
render icon_32x32@2x.png 64
render icon_128x128.png 128
render icon_128x128@2x.png 256
render icon_256x256.png 256
render icon_256x256@2x.png 512
render icon_512x512.png 512
render icon_512x512@2x.png 1024
iconutil --convert icns "$ICONSET" --output "$APP_BUNDLE/Contents/Resources/AppIcon.icns"
rm -rf "$ICONSET"

echo "==> Assinando (ad-hoc, sem Developer ID)…"
codesign --force --deep --sign - "$APP_BUNDLE"
codesign --verify --deep --strict "$APP_BUNDLE" && echo "assinatura ad-hoc ok"

echo "==> Verificando OpenVPN (dependência de runtime, via Homebrew)…"
if [ -x /opt/homebrew/sbin/openvpn ] || [ -x /usr/local/sbin/openvpn ]; then
  echo "openvpn encontrado."
else
  echo "AVISO: openvpn não encontrado. Instale com: brew install openvpn"
fi

if [ "${SKIP_DMG:-0}" != "1" ]; then
  echo "==> Gerando .dmg…"
  DMG_STAGING="$DIST_DIR/dmg-staging"
  rm -rf "$DMG_STAGING"
  mkdir -p "$DMG_STAGING"
  cp -R "$APP_BUNDLE" "$DMG_STAGING/"
  ln -s /Applications "$DMG_STAGING/Applications"
  DMG_PATH="$DIST_DIR/ConectorVPN-${VERSION}.dmg"
  rm -f "$DMG_PATH"
  hdiutil create -volname "$APP_NAME" -srcfolder "$DMG_STAGING" -ov -format UDZO "$DMG_PATH" > /dev/null
  rm -rf "$DMG_STAGING"
  echo "==> Pronto: $DMG_PATH"
fi

echo "==> Pronto: $APP_BUNDLE"
