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
