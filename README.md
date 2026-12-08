# Mensageria segura E2E multi-cliente (TP3 + TP4)

Trabalhos Práticos 3 e 4 de Segurança da Informação. Servidor TCP relay protegido por **TLS 1.3**, autenticação de usuários via **Google OAuth 2.0 / OIDC (PKCE + JWKS)**, autenticação do servidor **RSA-PSS com certificado pinado** e conversas ponta a ponta usando **X25519, HKDF-SHA256 e AES-128-GCM**.

O servidor valida o ID Token Google, distribui chaves públicas e encaminha frames cifrados. As chaves AES e a decifragem ficam nos clientes. A interface é de terminal, com envio e recebimento simultâneos.

## Comece por aqui

- [Leitura rápida do código e mapa dos requisitos](docs/leitura_do_codigo.md)

- [Guia da Pessoa 1: servidor, rede e autenticação](docs/estudo_pessoa_1.md)
- [Guia da Pessoa 2: cliente e criptografia E2E](docs/estudo_pessoa_2.md)
- [Roteiro da apresentação e demonstrações](docs/apresentacao.md)
- [Apresentação final com notas de fala](docs/apresentacao-final.pptx)
- [Apresentação final em PDF](docs/apresentacao-final.pdf)
- [Roteiro separado para a dupla em Word](docs/roteiro-dupla.docx)
- [Servidor remoto via Tailscale: conexão e administração](docs/servidor_remoto.md)
- [Especificação do protocolo e decisões sobre o enunciado](docs/protocolo.md)
- [Testes e resultados de validação](docs/testes.md)

## Instalação

Ambiente validado: Python 3.12 em Linux. A CLI usa entrada assíncrona por pipe e tem como alvo Linux/macOS; Windows não foi validado. Execute todos os comandos a partir da raiz do repositório.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
```

Para apenas executar o sistema, `requirements.txt` basta. O arquivo de desenvolvimento acrescenta as ferramentas de teste.

## Demonstração automática em um comando

```bash
.venv/bin/python -m scripts.demonstrar_falhas
```

O comando inicia seu próprio relay em uma porta local disponível e três clientes reais, executa os cenários e encerra tudo. Não depende de um servidor manual, de certificado em disco nem de acesso externo. Reutiliza os mesmos módulos do sistema interativo.

Saída esperada: `PASSOU E2E`, `PASSOU ADULTERAÇÃO`, `PASSOU REPLAY`, `PASSOU FRAMING`, `PASSOU RECONEXÃO`, `PASSOU PINNING`, `PASSOU TP4 TLS+OIDC+E2E`, `PASSOU TP4 SEM TLS`, `PASSOU TP4 SEM AUTH` e `PASSOU TP4 POLÍTICAS OIDC`.

Para executar só uma parte:

```bash
.venv/bin/python -m scripts.demonstrar_falhas --cenario tp4
.venv/bin/python -m scripts.demonstrar_falhas --cenario adulteracao
.venv/bin/python -m scripts.demonstrar_falhas --cenario replay
.venv/bin/python -m scripts.demonstrar_falhas --cenario framing
```

## Conversa interativa (TP4: TLS 1.3 + Google OIDC)

1. Gere a identidade RSA do TP3 (defesa em profundidade) uma única vez:

```bash
.venv/bin/python -m scripts.gerar_certificado
```

Cria `certs/server.key` (privada, permissão 600) e `certs/server.crt` (certificado público). O script recusa sobrescrever arquivos existentes.

2. Configure o arquivo `.env` a partir de [`.env.example`](.env.example) com:
   - `SERVER_HOST` (hostname DNS do certificado Let's Encrypt, ex.: `maquina.tailnet.ts.net` ou `chat.seudominio.com`) e `SERVER_PORT`
   - `TLS_CERT_PATH` e `TLS_KEY_PATH` (cadeia e chave privada emitidas pela Let's Encrypt)
   - `GOOGLE_CLIENT_ID` e `GOOGLE_CLIENT_SECRET` (OAuth 2.0 Desktop App no Google Cloud Console)
   - Políticas opcionais no servidor: `ALLOWED_DOMAINS`, `BLOCKED_EMAILS`, `MAX_CONNECTIONS_PER_USER`

3. Em um terminal, inicie o servidor (ou passe `--host 100.x.y.z` para escutar apenas na interface Tailscale):

```bash
.venv/bin/python -m src.server.main
```

Em outros dois ou três terminais (Linux/macOS ou WSL), execute em cada um:

```bash
.venv/bin/python -m src.client.main
```

Cada cliente valida primeiro `--cert`, abre o navegador para login Google (`Authorization Code + PKCE`), envia o ID Token pelo túnel **TLS 1.3**, mostra seu e-mail autenticado e UUID, e avisa quando peers entram ou saem. *(Para testar apenas o modo legado do TP3 sem TLS/OIDC, use `--legacy-no-tp4` no servidor e nos clientes.)*

Cada cliente mostra seu UUID e avisa quando peers entram ou saem. No primeiro cliente:

```text
/peers
/to 1
Olá, mensagem cifrada!
```

No destinatário, confira a recepção. Para responder, também use `/peers` e `/to 1`. Com três clientes, a numeração pode ser diferente em cada tela: identifique o destinatário pelo UUID mostrado ao lado do número.

| Comando | Ação |
|---|---|
| `/peers` | Lista os peers conectados e seus números |
| `/to NUMERO_OU_UUID` | Seleciona destinatário para as próximas linhas |
| `/send NUMERO_OU_UUID TEXTO` | Envia diretamente a um destinatário |
| `/id` | Mostra seu UUID |
| `/help` | Mostra a ajuda |
| `/quit` | Encerra o cliente |

O limite é de 4096 bytes UTF-8 por mensagem, não necessariamente 4096 caracteres. O servidor aceita, por padrão, até 20 conexões simultâneas, incluindo registros ainda em andamento.

## Configuração e reconexão

```bash
.venv/bin/python -m src.server.main --host 127.0.0.1 --port 8888 --max-clients 20
.venv/bin/python -m src.client.main --host chat.seudominio.com --port 8888 --cert certs/server.crt
.venv/bin/python -m src.client.main --id 00000000-0000-4000-8000-000000000001
```

Para testar mesmo UUID, encerre o cliente e repita o último comando. Há um novo handshake e novas chaves. Um UUID ainda ativo é recusado. Os caminhos de identidade do servidor podem ser definidos por `--key` e `--cert`, e os parâmetros TLS/OIDC via `.env` ou `--tls-cert`, `--tls-key`, `--google-client-id` e `--callback-port`.

Para usar computadores diferentes, configure o hostname DNS do servidor (com certificado Let's Encrypt válido para validação pela cadeia padrão do sistema operacional) e distribua previamente **somente o certificado RSA público (`certs/server.crt`)** para o pinning de defesa em profundidade. A chave RSA privada e a chave privada TLS ficam apenas no servidor. Certificados, chaves locais e `.env` são ignorados pelo Git.

## Testes

```bash
.venv/bin/python -m pytest -q
```

A suíte usa TCP em `127.0.0.1`, portas efêmeras e subprocessos da CLI. Um ambiente que proíbe sockets locais precisa liberar essa execução. As demonstrações manipulam frames em memória sem imprimir ou persistir chaves, salts, nonces ou frames completos.

## Como funciona

```mermaid
sequenceDiagram
    participant G as Google OAuth/OIDC
    participant A as Cliente A
    participant S as Servidor relay
    participant B as Cliente B

    A->>G: Login OAuth 2.0 (PKCE S256 + state + nonce)
    G-->>A: Authorization Code (callback local)
    A->>G: Troca code + code_verifier
    G-->>A: ID Token JWT (assinado RS256)

    A->>S: Handshake TLS 1.3 (Let's Encrypt)
    A->>S: AUTH (ID Token + nonce)
    S->>G: Busca chaves públicas (JWKS)
    G-->>S: Chaves públicas RS256
    Note over S: Valida assinatura, claims e políticas
    S-->>A: AUTH_OK (e-mail verificado)

    A->>S: UUID + chave pública X25519
    S-->>A: Certificado pinado + handshake RSA-PSS

    B->>G: Login OAuth 2.0 + PKCE
    G-->>B: ID Token JWT (assinado RS256)
    B->>S: TLS 1.3 + AUTH (ID Token) + UUID + X25519
    Note over S: Valida ID Token (JWKS) e políticas
    S-->>B: AUTH_OK + Certificado pinado + RSA-PSS

    S->>A: Peer B + salt do par, autenticados
    S->>B: Peer A + mesmo salt, autenticados
    Note over A,B: X25519 + HKDF: duas chaves E2E
    A->>S: Frame AES-GCM com IDs, nonce e contador
    S->>B: Mesmo frame cifrado
    Note over B: Valida contador, IDs, nonce e tag#59; decifra
```

## Garantias e limites

- **Canal de transporte (TP4):** TLS 1.3 exclusivo com certificado Let's Encrypt e verificação de hostname oculta `AUTH`, `REGISTER`, `client_id`, `pk_C`, `salt` e tamanhos de frame contra observadores passivos.
- **Identidade real e acesso (TP4):** Google OAuth 2.0 / OIDC (Authorization Code + PKCE `S256`) com validação criptográfica via JWKS (`RS256`), `iss`, `aud`, `exp`, `iat`, `nonce` e `email_verified`, além de bloqueio por domínio, e-mail e limite de conexões por usuário.
- Confidencialidade e integridade E2E pelo AES-GCM; IDs/contador são autenticados pelo AAD.
- Autenticidade do servidor reforçada em profundidade pelo certificado pinado e RSA-PSS; diretório e controles também são assinados.
- Replay E2E bloqueado no destinatário; replay administrativo bloqueado por contexto e contador.
- Comprometer futuramente a chave RSA não revela conversas passadas se os segredos efêmeros antigos tiverem sido descartados.
- O diretório pressupõe um servidor confiável para distribuir as chaves públicas corretas. Não há proteção contra um servidor malicioso que substitua chaves nem ratchet por mensagem.
- A implementação não protege padrões externos de tempo/tráfego TCP no nível da rede nem promete apagamento físico de memória em Python.

Logs do servidor contêm somente eventos (`autenticado email=...`, `conectado`, `encaminhado`, `desconectado`, `rejeitado motivo=...`), UUIDs e comprimentos — nunca ID Tokens, chaves, salts, nonces ou texto das conversas. Conversas aparecem apenas na interface dos clientes, sem serem gravadas em disco.

A implementação e os materiais de estudo foram preparados com assistência do Codex. A divisão dos guias é para compreensão e apresentação do código completo.
