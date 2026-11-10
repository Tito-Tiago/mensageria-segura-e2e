# Relay no servidor via Tailscale

## Acesso dos clientes

O relay está configurado no servidor Debian em `100.104.35.32:8888`.
Escuta somente nesse endereço Tailscale, não nas interfaces públicas.
Cada computador precisa estar conectado ao Tailscale e autorizado a acessar
esse servidor e porta pelas regras da rede.

Na raiz do projeto, execute em cada terminal cliente:

```bash
.venv/bin/python -m src.client.main --host 100.104.35.32 --port 8888 --cert certs/server-remoto.crt
```

Distribua previamente somente `certs/server-remoto.crt`, por canal confiável.
Neste computador, ele foi obtido por SSH e seu SHA-256 foi comparado com o
certificado no servidor. O certificado está ignorado pelo Git: clones novos
precisam receber uma cópia. A identidade local em `certs/server.crt` não foi
substituída; ela continua disponível para a demonstração local.

Para conversar, use `/peers`, `/to 1` e digite a mensagem. Para responder,
selecione também o destinatário no outro cliente.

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

- Identidade gerada no próprio servidor: `certs/server.key` e `certs/server.crt`.
  A chave privada tem permissão `600` e não foi copiada para este computador.
- Serviço de usuário: `mensageria-segura.service`, instalado em
  `/home/server/.config/systemd/user/` a partir de
  `deploy/mensageria-segura.service`.
- Serviço habilitado no boot, com reinício automático em caso de queda.
  O usuário remoto já tinha `Linger=yes`, permitindo execução sem sessão SSH.
- Limite: 20 conexões simultâneas.

A unit usa o caminho `%h/apps/mensageria-segura` e o IP Tailscale deste servidor.
Se o endereço ou caminho mudar, ajuste a unit, execute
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
