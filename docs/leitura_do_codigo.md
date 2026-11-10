# Como entender o projeto

O projeto tem três partes: o terminal recebe comandos, o cliente protege as mensagens e o servidor encaminha os bytes cifrados. Comece pelo caminho de uma mensagem; depois estude os detalhes do registro e do formato binário.

## Como executar o projeto

Este exemplo usa três terminais no mesmo computador: um para o servidor e dois para os clientes. O projeto foi validado com Python 3.12 no Linux. Execute os comandos a partir da pasta do projeto.

### 1. Preparar o ambiente

No primeiro terminal, entre na pasta e instale as dependências:

```bash
cd "/home/tiago/Documents/trabalho segurança"
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

### 2. Gerar o certificado

Se os arquivos `certs/server.key` e `certs/server.crt` ainda não existirem, gere-os uma vez:

```bash
.venv/bin/python -m scripts.gerar_certificado
```

O script não sobrescreve uma identidade existente. A chave `server.key` é privada; o certificado `server.crt` é público e deve ser distribuído aos clientes por um canal confiável.

### 3. Iniciar o servidor

No primeiro terminal, execute e deixe o servidor aberto:

```bash
.venv/bin/python -m src.server.main
```

Por padrão, ele escuta em `127.0.0.1:8888` e aceita até 20 conexões.

### 4. Abrir dois clientes

Abra um segundo terminal, entre na pasta do projeto e inicie o primeiro cliente:

```bash
cd "/home/tiago/Documents/trabalho segurança"
.venv/bin/python -m src.client.main
```

Repita os mesmos comandos em um terceiro terminal para iniciar o segundo cliente. Cada um mostrará seu UUID e avisará quando outro cliente entrar.

### 5. Trocar mensagens

No primeiro cliente, liste os participantes e selecione o outro:

```text
/peers
/to 1
Olá, esta é uma mensagem segura!
```

A mensagem aparecerá no terminal do destinatário. Para responder, use `/peers` e `/to 1` também no segundo cliente e digite a resposta. Com mais de dois clientes, confira o UUID exibido por `/peers`: os números podem ser diferentes em cada cliente.

Também é possível enviar diretamente com `/send NUMERO_OU_UUID TEXTO`. Use `/help` para ver os comandos, `/id` para mostrar seu UUID e `/quit` para sair. Encerre o servidor com `Ctrl+C` no terminal dele.

### 6. Executar as demonstrações e os testes

Para demonstrar troca E2E, adulteração, replay, framing, reconexão e pinning, execute na pasta do projeto:

```bash
.venv/bin/python -m scripts.demonstrar_falhas
```

A demonstração cria seu próprio servidor e clientes locais. Para rodar também a suíte de testes, instale as dependências de desenvolvimento e execute:

```bash
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q
```

Para conectar computadores diferentes, consulte o [guia do servidor remoto](servidor_remoto.md).

## 1. Enviar uma mensagem

Leia nesta ordem:

1. `src/client/main.py`: `execute_command` interpreta `/to`, `/send` ou texto digitado. Retorna o destinatário selecionado para a próxima linha.
2. `src/client/connection.py`: `send_message` encontra o estado do destinatário e converte o texto para UTF-8.
3. `src/client/crypto.py`: `encrypt_message` reserva o contador, monta nonce/AAD e cifra com AES-GCM.
4. `src/server/main.py`: `relay` confere o remetente e encaminha o corpo cifrado ao destinatário.
5. `src/client/connection.py`: `receive_loop` distingue conversa de controle; `accept_e2e` seleciona o remetente e entrega o texto validado à fila da interface.
6. `src/client/crypto.py`: `decrypt_message` verifica IDs, replay, IV e tag antes de atualizar o estado.

## 2. Entender como as chaves chegam aos clientes

Leia `SecureClient.connect → RelayServer.register → verify_welcome → accept_control → PeerDirectory.install → derive_peer_keys`.

- O cliente gera sua chave privada X25519 localmente e envia a pública.
- O servidor responde com certificado e assinatura; o cliente verifica o pin e a assinatura.
- O servidor anuncia as chaves públicas dos peers em controles assinados.
- Cada cliente combina sua privada com a pública do peer e deriva duas chaves AES com HKDF, uma por sentido.

A chave AES de envio de A corresponde à chave AES de recepção de B. O servidor guarda as chaves públicas, sem as privadas dos clientes ou as chaves AES.

## 3. Entender o terminal

Em `src/client/main.py`, cada função tem um papel:

| Função | Papel |
|---|---|
| `run` | Conectar, repetir leitura/comando e encerrar |
| `read_terminal_line` | Esperar uma linha ou a desconexão do servidor |
| `execute_command` | Interpretar comandos e enviar texto |
| `select_peer` | Resolver número ou UUID do destinatário |
| `display_messages` / `display_events` | Mostrar conversas e avisos |

A leitura assíncrona permite receber mensagens enquanto alguém digita e encerrar quando o servidor cai.

## Requisitos preservados

| Exigência do PDF | Onde conferir |
|---|---|
| Múltiplos clientes e relay sem decifragem | `RelayServer.register`, `relay` e `sessions` |
| Autenticação RSA-PSS e certificado pinado | `ServerIdentity.welcome` e `verify_welcome` |
| X25519 efêmero e HKDF-SHA256 | `SecureClient.connect` e `derive_peer_keys` |
| AES-128-GCM, nonce de 12 bytes e AAD | `PeerCipher.encrypt_message` e `decrypt_message` |
| Contador monotônico e rejeição de replay | `PeerCipher.seq_send`, `seq_recv` e `decrypt_message` |
| Framing com prefixo de 4 bytes | `src/common/framing.py` |
| Reconexão com novas chaves | `SecureClient.connect` e `PeerDirectory.clear` |
| Limite de 4096 bytes e logs sem segredos | `MAX_PLAINTEXT`, `encrypt_message` e logs do relay |
| Demonstrações de E2E, adulteração, replay e framing | `scripts/demonstrar_falhas.py` |

Os detalhes ambíguos do enunciado (formato da chave RSA, salt comum ao par e IV de recepção) continuam explicados em [protocolo.md](protocolo.md).

## O que a simplificação mudou

Funções menores separam a leitura do terminal, a interpretação dos comandos e a aplicação dos controles assinados. No recebimento, mensagens inválidas são descartadas; fila cheia gera um erro que encerra a conexão, sem precisar comparar o texto de exceções.

As proteções criptográficas, os formatos dos frames, os comandos e as demonstrações foram preservados. A simplificação é na organização da leitura; o número total de linhas pode crescer um pouco ao dar nomes próprios a cada etapa.
