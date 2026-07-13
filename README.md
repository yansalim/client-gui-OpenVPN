# Conector VPN (macOS)

Cliente gráfico OpenVPN com suporte a 2FA para **macOS 14 (Sonoma) ou mais recente** — 100% nativo em Swift/SwiftUI. Esta é a branch `macOS` do projeto; a versão para Ubuntu (Python/GTK4, `.deb`) vive na [branch `main`](https://github.com/yansalim/client-gui-OpenVPN/tree/main). As duas seguem as mesmas premissas de arquitetura e o mesmo protocolo, mas são implementações independentes — não compartilham código.

Você **seleciona (ou arrasta) o arquivo `.ovpn`**, digita **usuário e senha**, clica em **Entrar** e, se o servidor pedir, uma **janela flutuante de 2FA** aparece para o token.

## Recursos

- Interface SwiftUI 100% nativa — widgets Cocoa reais, não um toolkit portado. O `.app` final fica em torno de 1–2 MB, sem runtime de nenhuma linguagem embarcado.
- Seleção de perfil por clique **ou arrastar-e-soltar** (`.ovpn`/`.conf`), com suporte nativo do SwiftUI (`.onDrop`).
- 2FA nos três formatos do OpenVPN, numa janela própria flutuante:
  - **Desafio estático** (`static-challenge` → resposta `SCRV1`);
  - **Desafio dinâmico** (`AUTH_FAILED,CRV1:` → resposta `CRV1`);
  - **CR_TEXT** (`AUTH_PENDING`, OpenVPN 2.5+ → `cr-response`);
  - Servidores que esperam `senha+token` no mesmo campo também funcionam (digite tudo no campo Senha).
- Status ao vivo (conectando, aguardando 2FA, conectado com IP e tráfego ↓/↑) e log retrátil do OpenVPN.
- "Lembrar credenciais": usuário em `~/Library/Application Support/ConectorVPN/config.json`, senha no **Keychain** nativo do sistema (`Security.framework`, sem dependência externa).
- Privilégio root via `osascript ... with administrator privileges` — o diálogo nativo do macOS (Touch ID/senha), equivalente ao `pkexec`/polkit da versão Linux.
- Sem risco de processo root órfão: o OpenVPN conecta no socket de gerenciamento da GUI (`--management-client`) e encerra sozinho se o app cair ou for fechado.

## Instalação

1. Baixe `ConectorVPN-<versão>.dmg` na [página de releases](https://github.com/yansalim/client-gui-OpenVPN/releases) (procure pela tag `macos-v*`).
2. Dê duplo clique no `.dmg` para montá-lo — abre uma janela do Finder com **Conector VPN.app** e um atalho para **Applications**.
3. Arraste **Conector VPN.app** para o atalho **Applications**. Depois, ejete o `.dmg` (botão de ejetar na barra lateral do Finder, ou `⌘E`).
4. Instale o OpenVPN, se ainda não tiver — é uma dependência de runtime, não vem embutida no app:
   ```bash
   brew install openvpn
   ```
   (se não tiver o Homebrew: [brew.sh](https://brew.sh)).
5. Abra o **Conector VPN** em Applications. Como o app é assinado só localmente (ad-hoc — sem conta Apple Developer paga), o Gatekeeper vai recusar um duplo clique direto na primeira vez ("não é possível abrir porque é de um desenvolvedor não identificado"). Para abrir mesmo assim:
   - Clique com o **botão direito** (ou `Control`+clique) no ícone do app → **Abrir** → confirme **Abrir** na caixa de diálogo.
   - Isso só é necessário na primeira vez; das próximas o app abre normalmente com duplo clique.

## Como usar

1. Abra o **Conector VPN**.
2. Arraste seu arquivo `.ovpn` para a área indicada (ou clique nela para escolher pelo seletor de arquivos).
3. Digite usuário e senha; marque **Lembrar credenciais** se quiser (a senha fica no Keychain).
4. Clique em **Entrar**. O macOS vai pedir autenticação (Touch ID ou senha) para o app poder rodar o OpenVPN como root. Quando o servidor pedir, uma janela separada aparece para o código 2FA.
5. Para encerrar, clique em **Desconectar** (fechar a janela com a VPN ativa também desconecta, com confirmação).

## Construir a partir do código

Requer só o Xcode Command Line Tools (`xcode-select --install`) — tudo por linha de comando, sem precisar abrir o Xcode:

```bash
cd macos
./Scripts/build-app.sh              # gera dist/ConectorVPN.app + dist/ConectorVPN-<versão>.dmg
SKIP_DMG=1 ./Scripts/build-app.sh   # só o .app, pula o .dmg (mais rápido para iterar)
```

O script compila em modo release, monta a estrutura do `.app` (`Contents/MacOS`, `Contents/Resources`, `Info.plist`), gera o ícone `.icns` a partir do SVG do projeto (renderizado direto em cada resolução, sem upscaling), assina ad-hoc (`codesign --sign -`) e empacota o `.dmg` via `hdiutil` (com atalho para `/Applications`, para instalar arrastando).

## Desenvolvimento

```bash
cd macos
swift test                       # 71 testes: núcleo puro + integração real contra tests/fake_mgmt_server.py
swift run ConectorVPN --simulado # app de verdade, com um OpenVPN falso no lugar do real (sem root/VPN)
```

O modo `--simulado` reaproveita **o mesmo** `tests/fake_mgmt_server.py` usado pela versão Linux (script Python que fala o protocolo de gerenciamento por socket — ele não sabe nem importa em que linguagem está o cliente do outro lado). `CONECTOR_VPN_CENARIO=crv1` (ou `auth_fail`, `private_key`, `cr_text`, `drop`) troca o cenário.

Arquitetura, em resumo: `macos/Sources/ConectorVPNCore/` é o núcleo puro (protocolo, perfis, config, Keychain, elevação de privilégio) — testável por `swift test` sem nenhuma dependência de UI. `macos/Sources/ConectorVPN/` é a camada SwiftUI (`AppModel` observa o `VPNManager` e faz o marshalling de eventos das threads de fundo para a main actor, o mesmo papel que `GLib.idle_add` cumpre na versão GTK).

## Checklist de aceitação

1. `.dmg` monta, o app arrasta para `/Applications`; primeira abertura pede clique-direito → Abrir (Gatekeeper), depois abre normal.
2. Conectar com perfil real: diálogo do sistema (Touch ID/senha) → janela de 2FA → status "Conectado" com IP.
3. Senha errada → mensagem de erro e formulário liberado; cancelar o 2FA → volta ao formulário.
4. Desconectar → nenhum processo `openvpn` restante (`pgrep -a openvpn` vazio no Terminal). Forçar o fechamento do app com a VPN ativa → o OpenVPN encerra sozinho (sem processo root órfão).
5. "Lembrar credenciais" → reabrir o app → senha preenchida (item visível no app Acesso às Chaves/Keychain Access); desmarcar e reconectar → item removido.

## Ressalvas conhecidas

- **Pede autenticação a cada conexão**: sem conta Apple Developer paga não dá para instalar um helper privilegiado assinado, então não existe (ainda) um equivalente ao `permitir-sem-senha.sh` da versão Linux.
- **Sem notarização**: o `.dmg`/`.app` são assinados só localmente (ad-hoc). O Gatekeeper vai barrar a abertura direta na primeira vez — use clique-direito → Abrir.
- **`brew install openvpn`** é passo manual do usuário; o app verifica e avisa, mas nunca instala nada sozinho.
- O OpenVPN "puro" não aplica automaticamente o DNS enviado pelo servidor (sem hooks adicionais) — mesma ressalva da versão Linux.

---

# Ubuntu / Linux (Python + GTK4)

A versão para Ubuntu 22.04+ vive normalmente na [branch `main`](https://github.com/yansalim/client-gui-OpenVPN); o conteúdo abaixo descreve o que também está presente nesta branch (herdado da `main`), para referência.

## Recursos

- Interface nativa GTK4/libadwaita, em português.
- Seleção de perfil por clique ou arrastar-e-soltar (`.ovpn`/`.conf`).
- Mesmos três formatos de 2FA (SCRV1, CRV1, CR_TEXT).
- Status ao vivo e log do OpenVPN.
- "Lembrar credenciais": senha criptografada no chaveiro do sistema (GNOME Keyring, via libsecret).
- O OpenVPN roda como root via **pkexec/polkit** (diálogo nativo do sistema, com carência de ~5 min para reconectar); há uma opção opcional para dispensar esse prompt (`scripts/permitir-sem-senha.sh`).
- Mesmo invariante anti-processo-órfão da versão macOS (`--management-client`).

## Instalação

```bash
sudo apt install ./conector-vpn_0.1.1_all.deb
```

O ícone **Conector VPN** aparece no menu de aplicativos. As dependências (`openvpn`, GTK4, libadwaita etc.) são resolvidas pelo `apt`.

## Construir o .deb

Em qualquer máquina com Docker (inclusive macOS):

```bash
./build-deb.sh            # gera dist/conector-vpn_0.1.1_all.deb + lintian + teste de instalação
```

Diretamente num Ubuntu, sem Docker:

```bash
sudo apt install debhelper devscripts
dpkg-buildpackage -us -uc -b   # o .deb aparece no diretório pai
```

## Desenvolvimento

```bash
python3 -m unittest discover -s tests        # testes (núcleo puro, sem GTK — roda até no macOS)
PYTHONPATH=src python3 -m conector_vpn.main --simulado   # GUI com um OpenVPN falso (sem root/VPN)
```

Veja o histórico da branch `main` para o detalhamento completo (checklist de aceitação, `permitir-sem-senha.sh`, ressalvas de DNS/buffer de senha etc.).

## Licença

[MIT](LICENSE)
