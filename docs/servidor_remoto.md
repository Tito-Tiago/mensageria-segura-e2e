# Relay no servidor via Tailscale (TP4: TLS 1.3 + Google OIDC)

## Acesso dos clientes

O servidor pode rodar tanto no Debian remoto quanto localmente no PC (Windows + WSL) dentro da sua rede Tailscale com **MagicDNS** e **HTTPS Certificates** habilitados.

Na raiz do projeto, configure `.env` a partir de `.env.example` (com `SERVER_HOST` igual ao hostname DNS `*.ts.net` do servidor, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` e `SERVER_PINNED_CERT`) e execute em cada terminal cliente:

```bash
.venv/bin/python -m src.client.main
```

Ou explicitando os parâmetros:

```bash
.venv/bin/python -m src.client.main --host MAQUINA.tailnet.ts.net --port 8888 --cert certs/server-remoto.crt
```

- **Certificado TLS (Let's Encrypt):** gerado no servidor via `tailscale cert`; o cliente usa as CAs padrão do sistema operacional (`TLS_CA_FILE` vazio) e valida `check_hostname=True` contra `SERVER_HOST`. Por isso os clientes devem conectar pelo **hostname DNS** (`*.ts.net`), não pelo IP `100.x.y.z`.
- **Pinning RSA do TP3 (defesa em profundidade):** distribua previamente somente o certificado RSA público (`certs/server.crt` ou `certs/server-remoto.crt`) por canal confiável. Chaves privadas (`certs/server.key`, `certs/tls-privkey.pem`) e `.env` permanecem fora do Git.
- **Uso no WSL (Windows):** caso rode os clientes no WSL apontando para o servidor no Windows, use `wsl env BROWSER="/mnt/c/Program Files/Google/Chrome/Application/chrome.exe" .venv-wsl/bin/python -m src.client.main`.

Para conversar, use `/peers`, `/to 1` e digite a mensagem. Para responder, selecione também o destinatário no outro cliente.

## Cenários em outra máquina (outro notebook)

### Cenário A: o servidor permanece na máquina atual e o outro notebook atua apenas como cliente (peer)

1. **Tailscale:** conecte o outro notebook à mesma tailnet (usando a mesma conta ou compartilhando/convidando a conta da outra pessoa no painel do Tailscale).
2. **Firewall no servidor:** se o servidor estiver no Windows, libere a porta TCP configurada (`8888` por padrão) para entrada na interface Tailscale no Windows Defender Firewall.
3. **Configuração no notebook cliente:**
   - Clone o repositório e instale [`requirements.txt`](../requirements.txt).
   - Copie **somente** o certificado RSA público (`certs/server.crt`) do servidor para o notebook (nunca copie `certs/server.key` nem `certs/tls-privkey.pem`).
   - Crie o `.env` no notebook com os parâmetros do cliente:
     ```env
     SERVER_HOST=MAQUINA_DO_SERVIDOR.tailnet.ts.net
     SERVER_PORT=8888
     SERVER_PINNED_CERT=certs/server.crt
     GOOGLE_CLIENT_ID=...
     GOOGLE_CLIENT_SECRET=...
     OAUTH_CALLBACK_PORT=8765
     ```
4. **Google Cloud (*Test users*):** se o login no notebook usar outra conta Google e o aplicativo no Google Cloud estiver em modo *Testing*, cadastre esse e-mail em **Test users**.

### Cenário B: mover o servidor (e os peers) para o outro notebook

1. **Novo certificado Let's Encrypt:** o outro notebook terá outro nome DNS `*.ts.net`. Execute `tailscale cert` **na nova máquina servidora** para gerar `certs/tls-fullchain.pem` e `certs/tls-privkey.pem` correspondentes ao hostname dela.
2. **Identidade RSA (TP3):** gere `certs/server.key` e `certs/server.crt` no novo servidor (`python -m scripts.gerar_certificado`) e distribua o novo `certs/server.crt` para todos os clientes.
3. **Endereços no `.env`:**
   - No novo servidor: faça *bind* no IP Tailscale dessa máquina (`--host 100.x.y.z` ou via `SERVER_HOST`) e configure `TLS_CERT_PATH` e `TLS_KEY_PATH`.
   - Nos clientes: atualize `SERVER_HOST` para o hostname `*.ts.net` do novo notebook.
4. **Google OAuth:** o mesmo `GOOGLE_CLIENT_ID` e `GOOGLE_CLIENT_SECRET` continuam válidos em qualquer máquina, pois o redirecionamento usa `http://127.0.0.1:8765/callback` (observando apenas a lista de *Test users* no Google Cloud).

## Passo a passo no Windows + WSL (máquina independente)

Este fluxo permite executar servidor e clientes de forma totalmente independente em um único PC/notebook com Windows + WSL2 (por exemplo, para apresentação em sala de aula):

### 1. Clonar e criar os dois ambientes virtuais
No PowerShell, na raiz do projeto:

```powershell
git clone <URL_DO_REPOSITORIO>
cd mensageria-segura-e2e

# Ambiente Windows (servidor relay)
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt

# Ambiente WSL (clientes CLI e suíte de testes completa)
wsl python3 -m venv .venv-wsl
wsl .venv-wsl/bin/python -m pip install -r requirements-dev.txt
```

### 2. Conectar ao Tailscale e emitir o certificado Let's Encrypt
1. Instale o Tailscale no Windows e entre com uma **conta pessoal** (ex.: `@gmail.com` — contas institucionais vinculam a tailnets organizacionais que exigem aprovação de admin). No painel do Tailscale (`admin/dns`), confirme **MagicDNS** e **HTTPS Certificates** ativados.
2. Consulte o IP Tailscale (`100.A.B.C`) e o nome DNS (`MAQUINA.tailnet.ts.net`) desta máquina:
   ```powershell
   & "C:\Program Files\Tailscale\tailscale.exe" status
   ```
3. Emita o certificado Let's Encrypt para o hostname desta máquina:
   ```powershell
   & "C:\Program Files\Tailscale\tailscale.exe" cert --cert-file certs/tls-fullchain.pem --key-file certs/tls-privkey.pem MAQUINA.tailnet.ts.net
   ```

### 3. Gerar a identidade RSA do TP3 e configurar o `.env`
1. Gere a identidade RSA local do servidor (não sobrescreve se já existir):
   ```powershell
   .\.venv\Scripts\python.exe -m scripts.gerar_certificado
   ```
2. Crie o arquivo `.env` na raiz a partir de [`.env.example`](../.env.example), **sem comentários `#` no final das linhas** (apenas em linhas separadas):
   ```env
   SERVER_HOST=MAQUINA.tailnet.ts.net
   SERVER_PORT=8888

   SERVER_IDENTITY_KEY=certs/server.key
   SERVER_IDENTITY_CERT=certs/server.crt
   SERVER_PINNED_CERT=certs/server.crt

   TLS_CERT_PATH=certs/tls-fullchain.pem
   TLS_KEY_PATH=certs/tls-privkey.pem

   GOOGLE_CLIENT_ID=SEU_CLIENT_ID.apps.googleusercontent.com
   GOOGLE_CLIENT_SECRET=SEU_CLIENT_SECRET
   OAUTH_CALLBACK_PORT=8765

   ALLOWED_DOMAINS=
   BLOCKED_EMAILS=
   MAX_CONNECTIONS_PER_USER=3
   ```
   *(Atenção: `SERVER_HOST` deve ser o hostname `*.ts.net` da **própria máquina** onde o servidor está rodando; apontar para outro host com servidor ativo causa `certificado diferente do pin`.)*

### 4. Validar testes e demonstração antes da apresentação
```powershell
wsl .venv-wsl/bin/python -m pytest -q
wsl .venv-wsl/bin/python -m scripts.demonstrar_falhas
```

### 5. Executar servidor e clientes (3 terminais PowerShell)
- **Terminal 1 — Servidor no Windows** (fazendo *bind* no IP Tailscale `100.A.B.C` da própria máquina):
  ```powershell
  .\.venv\Scripts\python.exe -m src.server.main --host 100.A.B.C --port 8888
  ```
- **Terminais 2 e 3 — Clientes A e B no WSL** (abrindo o login Google direto no Chrome do Windows):
  ```powershell
  wsl env BROWSER="/mnt/c/Program Files/Google/Chrome/Application/chrome.exe" .venv-wsl/bin/python -m src.client.main
  ```
  - Se abrir o segundo cliente antes de concluir o login do primeiro, passe `--callback-port 8766` no segundo para não disputar a porta `8765`.
  - Se usar contas Google diferentes nos dois clientes com o app do Google Cloud em modo *Testing*, adicione todos os e-mails em **Test users**.
  - Se colegas de outros notebooks forem conectar neste servidor pela rede Tailscale, libere a porta TCP `8888` no Firewall do Windows.

## Instalação remota

- Usuário SSH: `server`, porta `2269`.
- Aplicação: `/home/server/apps/mensageria-segura`.
- Ambiente Python isolado: `.venv`, usando Python 3.13.5.
- Dependências de execução e testes instaladas a partir de
  `requirements-dev.txt`. Como o Python do servidor não tinha `ensurepip`,
  foi usado o `~/.local/bin/uv` já instalado:

  ```bash
  ~/.local/bin/uv pip install --python .venv/bin/python -r requirements-dev.txt
  ```

- Identidade RSA gerada no próprio servidor: `certs/server.key` e `certs/server.crt` (permissão `600` na chave privada).
- Certificado TLS Let's Encrypt via Tailscale (com **MagicDNS** e **HTTPS Certificates** ativos no painel):
  ```bash
  sudo tailscale set --operator=$USER
  tailscale cert --cert-file certs/tls-fullchain.pem --key-file certs/tls-privkey.pem MAQUINA.tailnet.ts.net
  chmod 600 certs/tls-privkey.pem
  ```
- Arquivo `.env` no servidor contendo `SERVER_HOST` (ex.: IP Tailscale `100.x.y.z` para escutar só na VPN), `SERVER_PORT=8888`, `TLS_CERT_PATH=certs/tls-fullchain.pem`, `TLS_KEY_PATH=certs/tls-privkey.pem`, `GOOGLE_CLIENT_ID` e políticas (`ALLOWED_DOMAINS`, `BLOCKED_EMAILS`, `MAX_CONNECTIONS_PER_USER`).
- Serviço de usuário: `mensageria-segura.service`, instalado em
  `/home/server/.config/systemd/user/` a partir de
  `deploy/mensageria-segura.service`, carregando `EnvironmentFile=-%h/apps/mensageria-segura/.env`.
- Serviço habilitado no boot, com reinício automático em caso de queda.
  O usuário remoto já tinha `Linger=yes`, permitindo execução sem sessão SSH.
- Limite: 20 conexões simultâneas.

A unit usa o caminho `%h/apps/mensageria-segura` e lê a configuração do `.env`.
Se o endereço ou `.env` mudar, ajuste o arquivo, execute
`systemctl --user daemon-reload` e reinicie o serviço. Se o Tailscale ainda não
tiver subido durante o boot, o serviço tenta iniciar novamente a cada 5 segundos.

## Administração

Conecte com `bash ~/ssh.sh`. Depois, no servidor:

```bash
systemctl --user status mensageria-segura.service --no-pager
journalctl --user -u mensageria-segura.service -n 50 --no-pager
systemctl --user restart mensageria-segura.service
```

Para interromper e desabilitar a inicialização automática:

```bash
systemctl --user disable --now mensageria-segura.service
```

Não regenere a identidade em cada inicialização: isso invalidaria o certificado
previamente distribuído aos clientes. Não copie a chave privada para clientes.

## Validação realizada

- Suíte completa no Debian/Python 3.13: 45 testes aprovados.
- Conexão deste computador ao relay pelo Tailscale com certificado pinado.
- Três clientes reais, com seis entregas cifradas entre todos os pares.
- Recusa de mensagem adulterada, replay e certificado incorreto.
- Reinício manual do serviço seguido de repetição bem-sucedida dos testes remotos.
- Serviço lido de volta como `active` e `enabled`, porta vinculada somente a
  `100.104.35.32:8888` e certificado local com o mesmo SHA-256 do remoto.

O boot completo da máquina não foi testado. O acesso por outros computadores
depende de suas permissões Tailscale e deve ser conferido antes da apresentação.

## Plano B sem rede

A demonstração automática continua independente do servidor remoto:

```bash
.venv/bin/python -m scripts.demonstrar_falhas
```
