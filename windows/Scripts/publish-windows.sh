#!/usr/bin/env bash
# Publica o Conector VPN nativo (C#/Avalonia) para Windows — roda em
# qualquer sistema operacional, já que o SDK do .NET baixa os runtime
# packs do Windows via NuGet (nenhuma máquina Windows nem CI necessários
# para este build). Gera um .zip pronto pra testar manualmente.
#
# Uso:
#   ./Scripts/publish-windows.sh
#
# Limite aceito: sem Native AOT (que não compila de forma confiável a
# partir do macOS/Linux) — build self-contained comum (JIT), maior e um
# pouco mais lento no startup que o ideal, mas plenamente funcional.
set -euo pipefail
cd "$(dirname "$0")/.."   # .../windows

VERSION="0.1.0"
RID="win-x64"
OUTPUT_DIR="dist/win-x64"
ZIP_NAME="ConectorVPN-windows-${VERSION}.zip"

command -v dotnet >/dev/null || {
  echo "dotnet não encontrado no PATH (export PATH=\"\$HOME/.dotnet:\$PATH\")." >&2
  exit 1
}

echo "==> Publicando (${RID}, self-contained)…"
rm -rf "$OUTPUT_DIR"
dotnet publish src/ConectorVPN.App/ConectorVPN.App.csproj \
  -c Release \
  -r "$RID" \
  --self-contained true \
  -p:PublishSingleFile=true \
  -p:IncludeNativeLibrariesForSelfExtract=true \
  -p:DebugType=none \
  -o "$OUTPUT_DIR"

echo "==> Empacotando .zip…"
# .pdb aqui são símbolos de depuração das bibliotecas nativas (SkiaSharp/
# HarfBuzzSharp) copiados pelo SDK junto do publish — não são gerados pelo
# nosso build (já desligamos DebugType) e são inúteis pro usuário final,
# só inflam o pacote (~100MB de símbolos que ninguém vai usar).
mkdir -p dist
ZIP_PATH="$(pwd)/dist/${ZIP_NAME}"
rm -f "$ZIP_PATH"
(cd "$OUTPUT_DIR" && zip -qr "$ZIP_PATH" . -x "*.pdb")

echo "==> Conteúdo do pacote:"
unzip -l "$ZIP_PATH"

echo "==> Pronto: dist/${ZIP_NAME} ($(du -h "$ZIP_PATH" | cut -f1))"
