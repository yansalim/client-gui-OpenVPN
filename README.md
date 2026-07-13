# Conector VPN

Cliente gráfico OpenVPN com suporte a 2FA — para **Ubuntu 22.04+** (Python/GTK4, empacotado como `.deb`) e para **macOS 14+** (nativo em Swift/SwiftUI, nesta branch `macOS`). As duas versões seguem as mesmas premissas e o mesmo protocolo, mas são implementações independentes: não compartilham código, só arquitetura.

Substitui o fluxo antigo de script no terminal: você **seleciona (ou arrasta) o arquivo `.ovpn`**, digita **usuário e senha**, clica em **Entrar** e, se o servidor pedir, uma **janela flutuante de 2FA** aparece para o token.

## Recursos

- Interface nativa GTK4/libadwaita, em português.
- Seleção de perfil por clique ou arrastar-e-soltar (`.ovpn`/`.conf`).
- 2FA nos três formatos do OpenVPN:
  - **Desafio estático** (`static-challenge` → resposta `SCRV1`);
  - **Desafio dinâmico** (`AUTH_FAILED,CRV1:` → resposta `CRV1`);
  - **CR_TEXT** (`AUTH_PENDING`, OpenVPN 2.5+ → `cr-response`);
  - Servidores que esperam `senha+token` no mesmo campo também funcionam (digite tudo no campo Senha).
- Status ao vivo (conectando, aguardando 2FA, conectado com IP e tráfego ↓/↑) e log do OpenVPN.
- "Lembrar credenciais": usuário no arquivo de configuração, senha **criptografada no chaveiro do sistema** (GNOME Keyring, via libsecret).
- O OpenVPN roda como root via **pkexec/polkit** (diálogo nativo do sistema, com carência de ~5 min para reconectar); a interface roda como usuário comum.
- Sem risco de processo root órfão: o OpenVPN conecta no socket de gerenciamento da GUI (`--management-client`) e encerra sozinho se a GUI morrer.

## Instalação

```bash
sudo apt install ./conector-vpn_0.1.1_all.deb
```

O ícone **Conector VPN** aparece no menu de aplicativos. As dependências (`openvpn`, GTK4, libadwaita etc.) são resolvidas pelo `apt`.

## Como usar

1. Abra o **Conector VPN**.
2. Arraste seu arquivo `.ovpn` para a área indicada (ou clique nela para escolher).
   - Perfis autocontidos (certificados inline) são copiados para `~/.config/conector-vpn/profiles/`; perfis que referenciam `ca`/`cert`/`key` externos são usados no local original.
3. Digite usuário e senha; marque **Lembrar credenciais** se quiser.
4. Clique em **Entrar**, confirme a autorização do sistema (polkit) e, quando o servidor pedir, digite o token na janela de 2FA.
5. Para encerrar, clique em **Desconectar** (fechar a janela também desconecta, com confirmação).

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

> Como funciona: um `.deb` é um arquivo `ar` com metadados (`debian/control`: nome, versão, dependências) e os arquivos a instalar (`debian/install`). O `debhelper` (`debian/rules` com `dh`) monta tudo; os caches de ícones/atalhos são atualizados por triggers do dpkg, sem scripts de pós-instalação.

## Desenvolvimento

```bash
python3 -m unittest discover -s tests        # testes (núcleo puro, sem GTK — roda até no macOS)
PYTHONPATH=src python3 -m conector_vpn.main --simulado   # GUI com um OpenVPN falso (sem root/VPN)
```

O modo `--simulado` usa `tests/fake_mgmt_server.py` no lugar do OpenVPN real e percorre o fluxo completo (credenciais → 2FA → conectado). `CONECTOR_VPN_CENARIO=crv1` (ou `auth_fail`, `private_key`, `cr_text`, `drop`) troca o cenário.

Arquitetura, em resumo: a GUI escuta num socket unix em `$XDG_RUNTIME_DIR/conector-vpn/` e lança `pkexec openvpn --management-client …`; toda a conversa (credenciais, desafios 2FA, estado, log, desconexão via `signal SIGTERM`) passa pela interface de gerenciamento do OpenVPN — o mesmo mecanismo usado pelo NetworkManager e pelo OpenVPN GUI do Windows.

## Conectar sem digitar a senha do sistema

Por padrão, o polkit pede a senha a cada conexão (a carência de `auth_admin_keep`
dura só ~5 minutos). Se você usa o Conector VPN sozinho na sua máquina e quer
dispensar esse prompt, rode uma vez:

```bash
sudo /usr/share/conector-vpn/scripts/permitir-sem-senha.sh
```

Isso cria uma regra do polkit (o script detecta automaticamente o formato certo:
`.pkla` no Ubuntu 22.04, `.rules` no 24.04+) que libera **só a ação de iniciar
o OpenVPN por este app**, e **só para o seu usuário** — nenhuma outra operação
de root no sistema é afetada. Para reverter:

```bash
sudo /usr/share/conector-vpn/scripts/revogar-sem-senha.sh
```

> **Trade-off de segurança:** o arquivo `.ovpn` já roda como root (diretivas
> `up`/`script-security`); a senha do polkit é uma barreira extra contra um
> perfil malicioso ou uma sessão comprometida. Ao dispensá-la, essa barreira
> some. Numa máquina pessoal de uso único isso costuma ser um bom trade-off;
> numa máquina compartilhada, avalie antes de habilitar.

## Checklist de aceitação (após instalar no Ubuntu)

1. Ícone aparece no menu; app abre.
2. Conectar com perfil real: diálogo polkit em pt-BR → janela 2FA → status "Conectado" com IP (`ip addr show tun0` confirma).
3. Senha errada → mensagem de erro e formulário liberado; cancelar o 2FA → "Conexão cancelada".
4. Desconectar → `pgrep -a openvpn` vazio. Matar a GUI com `kill -9` durante a conexão → o openvpn encerra sozinho.
5. "Lembrar credenciais" → reabrir o app → senha preenchida (item visível no Seahorse); desmarcar → item removido.
6. `sudo apt remove conector-vpn` limpa tudo.

## Ressalvas conhecidas

- **DNS**: o openvpn "puro" não aplica `dhcp-option DNS` no Ubuntu sem hooks do systemd-resolved (mesmo comportamento do script antigo). Se nomes internos não resolverem, adicione ao seu `.ovpn`: `script-security 2`, `up /etc/openvpn/update-resolv-conf`, `down /etc/openvpn/update-resolv-conf` (pacote `openvpn-systemd-resolved` é uma alternativa).
- **O `.ovpn` roda como root**: diretivas `up`/`script-security` do arquivo são executadas com privilégio — use apenas perfis de fonte confiável (mesmo modelo de confiança do `sudo openvpn`).
- **Senhas muito longas + desafio estático**: o OpenVPN 2.5 tem buffer de 128 bytes para o campo de senha; a resposta `SCRV1` (base64) pode estourá-lo com senhas grandes. O OpenVPN 2.6 (Ubuntu 24.04) não tem esse limite.
- Sem ícone de bandeja no v1 (o GNOME exige extensão para tray). Multi-perfil e tradução (gettext) ficam para versões futuras.

---

# macOS (nativo, Swift/SwiftUI)

Versão 100% nativa: binário Swift compilado, interface SwiftUI genuína (widgets Cocoa de verdade, não um toolkit embutido) — o `.app` final fica em torno de 1–2 MB, sem runtime de nenhuma linguagem embarcado. Segue as mesmas premissas da versão Linux (protocolo de gerenciamento do OpenVPN, topologia GUI-escuta/OpenVPN-conecta para nunca deixar processo root órfão, 2FA nos três formatos), mas com um upgrade real sobre o Linux: o SwiftUI tem suporte nativo a arrastar-e-soltar, então essa funcionalidade funciona plenamente aqui.

## Recursos (macOS)

- Interface SwiftUI nativa (widgets Cocoa reais — não é um toolkit portado).
- Seleção de perfil por clique ou arrastar-e-soltar (`.ovpn`/`.conf`), com suporte nativo do SwiftUI (`.onDrop`).
- Mesmos três formatos de 2FA da versão Linux (SCRV1, CRV1, CR_TEXT) numa janela própria flutuante.
- Status ao vivo, log retrátil, confirmação ao fechar com VPN conectada.
- "Lembrar credenciais": usuário em `~/Library/Application Support/ConectorVPN/config.json`, senha no **Keychain** nativo (`Security.framework`, sem dependência externa).
- OpenVPN via **Homebrew** (`brew install openvpn`), nunca embutido no app nem instalado automaticamente.
- Privilégio root via `osascript ... with administrator privileges` (o diálogo nativo do macOS — Touch ID/senha), equivalente ao `pkexec` do Linux.

## Instalação (macOS)

1. Baixe `ConectorVPN-<versão>.dmg`, monte-o e arraste **Conector VPN.app** para `/Applications`.
2. Instale o OpenVPN, se ainda não tiver: `brew install openvpn`.
3. Na primeira abertura, o Gatekeeper vai avisar "desenvolvedor não identificado" (o app é assinado só localmente/ad-hoc — sem conta Apple Developer paga). Clique com o **botão direito → Abrir** uma vez; das próximas vezes abre normalmente.

## Como usar (macOS)

Igual ao Linux: escolher/arrastar o `.ovpn`, usuário e senha, **Entrar**, autorizar no diálogo do sistema, responder o 2FA na janela flutuante quando pedido, **Desconectar** para encerrar.

## Construir (macOS)

Requer Xcode/Swift (já vem no Xcode Command Line Tools) — sem precisar abrir o Xcode, tudo por linha de comando:

```bash
cd macos
./Scripts/build-app.sh          # gera dist/ConectorVPN.app + dist/ConectorVPN-<versão>.dmg
SKIP_DMG=1 ./Scripts/build-app.sh   # só o .app, pula o .dmg (mais rápido para iterar)
```

O script compila em modo release, monta a estrutura do `.app` (`Contents/MacOS`, `Contents/Resources`, `Info.plist`), gera o ícone `.icns` a partir do SVG já usado no Linux (renderizado direto em cada resolução, sem upscaling), assina ad-hoc (`codesign --sign -`) e empacota o `.dmg` via `hdiutil` (com atalho para `/Applications`, para instalar arrastando).

## Desenvolvimento (macOS)

```bash
cd macos
swift test                       # 71 testes: núcleo puro + integração real contra tests/fake_mgmt_server.py
swift run ConectorVPN --simulado # app de verdade, com um OpenVPN falso no lugar do real (sem root/VPN)
```

O modo `--simulado` reaproveita **o mesmo** `tests/fake_mgmt_server.py` usado pelos testes automatizados (script Python que fala o protocolo de gerenciamento por socket — ele não sabe nem importa em que linguagem está o cliente do outro lado). `CONECTOR_VPN_CENARIO=crv1` (ou `auth_fail`, `private_key`, `cr_text`, `drop`) troca o cenário, igual no Linux.

Arquitetura, em resumo: `Sources/ConectorVPNCore/` é o núcleo puro (protocolo, perfis, config, Keychain, elevação de privilégio) — testável por `swift test` sem nenhuma dependência de UI. `Sources/ConectorVPN/` é a camada SwiftUI (`AppModel` observa o `VPNManager` e faz o marshalling de eventos das threads de fundo para a main actor, o mesmo papel que `GLib.idle_add` cumpre no lado GTK).

## Ressalvas conhecidas (macOS)

- **Pede autenticação a cada conexão**: sem conta Apple Developer paga não dá para instalar um helper privilegiado assinado, então não existe (ainda) um equivalente ao `permitir-sem-senha.sh` do Linux nesta versão.
- **Sem notarização**: o `.dmg`/`.app` são assinados só localmente (ad-hoc). O Gatekeeper vai barrar a abertura direta na primeira vez — use clique-direito → Abrir.
- **`brew install openvpn`** é passo manual do usuário; o app verifica e avisa, mas nunca instala nada sozinho.
- Mesma ressalva de DNS da versão Linux: o OpenVPN "puro" não aplica automaticamente o DNS enviado pelo servidor.

## Licença

[MIT](LICENSE)
