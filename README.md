# Conector VPN (Windows)

Cliente gráfico OpenVPN com suporte a 2FA para **Windows 10/11** — nativo em C#/Avalonia (tema Fluent). Esta é a branch `windows` do projeto; a versão para Ubuntu (Python/GTK4, `.deb`) vive na [branch `main`](https://github.com/yansalim/client-gui-OpenVPN/tree/main) e a versão nativa para macOS (Swift/SwiftUI) na [branch `macOS`](https://github.com/yansalim/client-gui-OpenVPN/tree/macOS). As três seguem as mesmas premissas de arquitetura e o mesmo protocolo, mas são implementações independentes — não compartilham código.

Você **seleciona (ou arrasta) o arquivo `.ovpn`**, digita **usuário e senha**, clica em **Entrar** e, se o servidor pedir, uma **janela flutuante de 2FA** aparece para o token.

## Recursos

- Interface nativa em C#/Avalonia (tema Fluent — visual convincente de app nativo do Windows).
- Seleção de perfil por clique ou arrastar-e-soltar (`.ovpn`/`.conf`).
- 2FA nos três formatos do OpenVPN, numa janela própria flutuante:
  - **Desafio estático** (`static-challenge` → resposta `SCRV1`);
  - **Desafio dinâmico** (`AUTH_FAILED,CRV1:` → resposta `CRV1`);
  - **CR_TEXT** (`AUTH_PENDING`, OpenVPN 2.5+ → `cr-response`);
  - Servidores que esperam `senha+token` no mesmo campo também funcionam (digite tudo no campo Senha).
- Status ao vivo (conectando, aguardando 2FA, conectado com IP e tráfego ↓/↑) e log retrátil do OpenVPN.
- "Lembrar credenciais": usuário em `%APPDATA%\ConectorVPN\config.json`, senha no **Windows Credential Manager** (via P/Invoke a `advapi32.dll`, sem dependência externa).
- Privilégio elevado via **UAC** (User Account Control) — o diálogo nativo do Windows, equivalente ao `pkexec`/polkit (Linux) e ao `osascript` (macOS).
- Sem risco de processo elevado órfão: o OpenVPN conecta no socket de gerenciamento da GUI (`--management-client`, socket unix — suportado nativamente no Windows 10 1803+) e encerra sozinho se o app cair ou for fechado.

## Instalação

1. Baixe `ConectorVPN-windows-<versão>.zip` na [página de releases](https://github.com/yansalim/client-gui-OpenVPN/releases) (procure pela tag `windows-v*`) e extraia — só tem um arquivo, `ConectorVPN.App.exe` (é self-contained: não precisa instalar .NET separadamente).
2. Instale o OpenVPN oficial (traz o driver TAP/Wintun necessário para a VPN funcionar no Windows): [openvpn.net/community-downloads](https://openvpn.net/community-downloads/). O app procura o executável em `C:\Program Files\OpenVPN\bin\openvpn.exe`.
3. Dê duplo clique em `ConectorVPN.App.exe`. Como o executável não é assinado digitalmente (sem certificado de assinatura de código), o **SmartScreen do Windows** pode avisar "O Windows protegeu seu PC": clique em **Mais informações** → **Executar assim mesmo**. Isso só costuma acontecer na primeira execução.

## Como usar

1. Abra o **Conector VPN**.
2. Arraste seu arquivo `.ovpn` para a área indicada (ou clique nela para escolher pelo seletor de arquivos).
3. Digite usuário e senha; marque **Lembrar credenciais** se quiser (a senha fica no Credential Manager).
4. Clique em **Entrar**. O Windows vai pedir autorização via **UAC** para o app poder rodar o OpenVPN com privilégio elevado. Quando o servidor pedir, uma janela separada aparece para o código 2FA.
5. Para encerrar, clique em **Desconectar** (fechar a janela com a VPN ativa também desconecta, com confirmação).

## Construir a partir do código

O `.NET SDK` (9.0+) roda em qualquer sistema operacional, então dá pra compilar e gerar o `.exe` do Windows a partir de **qualquer máquina** (Windows, macOS ou Linux) — sem precisar de CI nem de uma máquina Windows para este passo:

```bash
cd windows
./Scripts/publish-windows.sh   # gera dist/ConectorVPN-windows-<versão>.zip (~40 MB)
```

O script roda `dotnet publish -r win-x64 --self-contained -p:PublishSingleFile=true`, produzindo um único `.exe` autocontido (inclui o runtime do .NET — não precisa instalar nada além do próprio app), e empacota num `.zip`.

> **Limite aceito:** o build é self-contained comum (JIT), não Native AOT — o compilador/linker do Native AOT para Windows não roda de forma confiável fora do Windows. Isso deixa o `.exe` maior (~100 MB descompactado) e um pouco mais lento para abrir da primeira vez do que um build AOT seria; funcionalmente é o mesmo app. Um build AOT otimizado fica como melhoria futura, via GitHub Actions com runner Windows.

## Desenvolvimento

```bash
cd windows
dotnet test                                          # 54 testes: núcleo puro + integração real
                                                       # contra tests/fake_mgmt_server.py
dotnet run --project src/ConectorVPN.App -- --simulado   # app de verdade, com um OpenVPN falso (sem elevação/VPN)
```

O modo `--simulado` reaproveita **o mesmo** `tests/fake_mgmt_server.py` usado pelas versões Linux/macOS (script Python que fala o protocolo de gerenciamento por socket — ele não sabe nem importa em que linguagem está o cliente do outro lado). `CONECTOR_VPN_CENARIO=crv1` (ou `auth_fail`, `private_key`, `cr_text`, `drop`) troca o cenário.

Arquitetura, em resumo: `windows/src/ConectorVPN.Core/` é o núcleo puro (protocolo, perfis, config, Credential Manager, elevação via UAC) — testável por `dotnet test` sem nenhuma dependência de UI, inclusive fora do Windows. `windows/src/ConectorVPN.App/` é a camada Avalonia (`AppModel` observa o `VpnManager` e faz o marshalling de eventos das threads de fundo para a UI thread via `Dispatcher.UIThread.Post`, o mesmo papel que `GLib.idle_add` cumpre na versão GTK e `Task { @MainActor in }` na versão Swift).

Uma vantagem técnica do Windows sobre o macOS nesse desenho: a elevação via UAC devolve uma exceção clara e imediata (`Win32Exception`, código 1223) se o usuário cancelar o prompt — não precisa inferir a partir de texto de erro como no `osascript`.

## Checklist de aceitação

1. `.exe` abre (contornando o aviso do SmartScreen na primeira vez).
2. Conectar com perfil real: diálogo do UAC → janela de 2FA → status "Conectado" com IP.
3. Senha errada → mensagem de erro e formulário liberado; cancelar o 2FA → volta ao formulário.
4. Desconectar → nenhum processo `openvpn.exe` restante (Gerenciador de Tarefas). Forçar o fechamento do app com a VPN ativa → o OpenVPN encerra sozinho (sem processo elevado órfão).
5. "Lembrar credenciais" → reabrir o app → senha preenchida (item visível no Gerenciador de Credenciais do Windows); desmarcar e reconectar → item removido.

## Ressalvas conhecidas

- **Pede autorização (UAC) a cada conexão**: não há assinatura de código nem um serviço elevado instalado, então não existe (ainda) um equivalente ao `permitir-sem-senha.sh` do Linux nesta versão.
- **Sem assinatura digital**: o SmartScreen avisa na primeira execução — instruções acima para contornar.
- **Driver TAP/Wintun** vem do instalador oficial do OpenVPN — nunca instalado automaticamente pelo app.
- O OpenVPN "puro" não aplica automaticamente o DNS enviado pelo servidor (sem hooks adicionais) — mesma ressalva das outras versões.

---

# Ubuntu / Linux (Python + GTK4) e macOS (Swift/SwiftUI)

As outras duas versões vivem normalmente nas branches [`main`](https://github.com/yansalim/client-gui-OpenVPN) (Linux) e [`macOS`](https://github.com/yansalim/client-gui-OpenVPN/tree/macOS); o código de ambas também está presente nesta branch (herdado da `main`), para referência.

- **Linux**: `sudo apt install ./conector-vpn_0.1.1_all.deb` — veja `debian/`, `build-deb.sh` e `scripts/` na raiz do repositório.
- **macOS**: veja o diretório `macos/` e o README da branch `macOS` para instruções de build/instalação.

## Licença

[MIT](LICENSE)
