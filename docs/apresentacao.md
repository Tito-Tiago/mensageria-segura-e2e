# Roteiro da apresentação em dupla

Documento separado: [roteiro-dupla.docx](roteiro-dupla.docx).

	Slides: [apresentacao-final.pptx](apresentacao-final.pptx) e [versão PDF](apresentacao-final.pdf).

Roteiro da apresentação em dupla

Mensageria segura multi-cliente. Este roteiro acompanha os 7 slides de apresentacao-final.pptx e orienta as falas, a explicação do código e as demonstrações exigidas no Trabalho Prático 3.

Duração prevista: cerca de 12 minutos. Pessoa 1 apresenta os slides 1 a 4. Pessoa 2 apresenta os slides 5 a 7 e encerra. Há uma única passagem de fala, depois do slide 4.

### Preparação antes da apresentação

Abrir os slides e o editor. Separar cinco terminais na raiz do projeto: Servidor, A, B, C e Testes. Deixar os comandos prontos para executar diante da turma.

Conferir dependências e certificado conforme o README. Se a identidade ainda não existir, executar uma única vez .venv/bin/python -m scripts.gerar_certificado. O script recusa sobrescrever uma identidade existente.

No editor, deixar abertos main.py do servidor, handshake.py do cliente e crypto.py do cliente. Cada pessoa explica os trechos indicados em sua parte, mesmo sem pergunta do professor.

Ensaiar os quatro cenários obrigatórios e a conversa manual. Não imprimir chaves, segredos, salts, nonces ou frames completos. Conversas fictícias aparecem apenas nas interfaces dos clientes.

## Pessoa 1

### Slide 1 Mensageria segura multi-cliente

Responsável: Pessoa 1. Tempo acumulado: 0:00 a 0:30.

#### Fala sugerida

Olá! Vamos apresentar nosso sistema de mensageria segura multi-cliente. Cada cliente cifra e decifra o conteúdo no próprio computador. O servidor funciona como relay: distribui chaves públicas e encaminha mensagens cifradas. Eu vou explicar servidor, rede e autenticação. Depois, meu colega vai apresentar as chaves e a proteção das mensagens.

#### Ações durante a fala

Apresentar os dois integrantes pelos nomes reais. Cada integrante fala nos slides de sua parte.

Manter slides, editor e terminais preparados. A apresentação segue até o slide 7, sem slides extras.

### Slide 2 Framing TCP e sessões do servidor

Responsável: Pessoa 1. Tempo acumulado: 0:30 a 2:00.

#### Fala sugerida

O TCP entrega um fluxo de bytes. Para separar as mensagens, cada frame começa com quatro bytes de tamanho, em big-endian. O programa lê o tamanho e depois o corpo completo. Aceita envelopes de 2 a 65.536 bytes e rejeita comprimentos fora desse limite antes de ler o corpo.

O servidor usa sessions para relacionar cada UUID à sua conexão. A sessão guarda writer, chave pública X25519, salt e contexto. seq_send começa em zero e ordena controles assinados do servidor. seq_recv começa em menos um e fica reservado nesta versão. Os contadores ponta a ponta ficam nos clientes, separados por par e direção.

Neste trecho de relay, o servidor compara o remetente com o UUID da conexão, procura o destinatário e encaminha o mesmo payload cifrado. Não chama AES-GCM. O padrão é aceitar até 20 conexões; o servidor recusa novas conexões ao atingir o limite. Os logs registram eventos, IDs, tamanhos e motivos de rejeição, sem segredos ou conversas.

#### Ações durante a fala

Exibir a classe Session e apontar os campos, sem percorrer o arquivo inteiro.

Exibir relay e destacar a validação do remetente, a busca por destinatário e write_frame. Voltar aos slides.

#### Código para mostrar

src/server/main.py — Session, linhas 18 a 27. UUID, chave pública, writer, salt, contexto e contadores administrativos.

src/server/main.py — relay, linhas 109 a 124. Validação do remetente e encaminhamento sem decifragem.

### Slide 3 Autenticação do servidor

Responsável: Pessoa 1. Tempo acumulado: 2:00 a 3:30.

#### Fala sugerida

O cliente gera um par X25519 novo e envia seu UUID v4 binário, de 16 bytes, com a chave pública de 32 bytes raw. O servidor tem uma chave RSA de 2048 bits e um certificado autoassinado. O cliente já possui uma cópia confiável desse certificado, chamada pin.

O servidor usa RSA-PSS com SHA-256 para assinar o hash que vincula sua chave pública, a chave pública do cliente, o UUID e um salt de 16 bytes. Na implementação, a chave RSA usa DER/SPKI nesse material. O cliente compara o certificado com o pin e verifica a assinatura sobre os dados do seu próprio registro.

Na função verify_welcome, esta comparação rejeita outro certificado. Depois, a verificação da assinatura confirma que a resposta corresponde ao registro. O servidor também assina os anúncios dos participantes. Destino, contexto e contador protegem esses controles contra uso em outra sessão ou repetição.

#### Ações durante a fala

Abrir verify_welcome e mostrar compare_digest, transcript_hash e key.verify. Essa explicação faz parte da apresentação, mesmo sem pergunta do professor.

Se pedirem o lado que assina, mostrar ServerIdentity.welcome. Voltar ao slide e preparar a demonstração.

#### Código para mostrar

src/client/handshake.py — verify_welcome, linhas 13 a 34. Comparação do certificado e verificação RSA-PSS.

src/server/identity.py — welcome, linhas 98 a 101. Formação da resposta assinada, para consulta.

### Slide 4 Demonstração com três clientes

Responsável: Pessoa 1. Tempo acumulado: 3:30 a 6:30.

#### Fala sugerida

Vou iniciar o servidor e conectar três clientes, que vamos chamar de A, B e C. Cada terminal mostra seu UUID. Em A, vou identificar B pela lista, selecionar o destinatário e enviar uma mensagem. B recebeu e agora responde. C não recebe essa conversa. Em seguida, A envia uma mensagem diretamente para C.

Agora executo o cenário E2E para verificar também a criptografia do destinatário. Esse cenário cria outro relay e três clientes locais com os mesmos módulos. Além da troca nos dois sentidos, entrega o frame de teste à rotina criptográfica com a chave do terceiro cliente. A tag falha. Assim, o teste verifica que C não consegue decifrar a conversa de A com B.

No cenário de framing, o script envia o comprimento 0xffffffff, acima do limite. O relay fecha apenas essa conexão. O cenário confirma que os clientes legítimos continuam funcionando. Agora a Pessoa 2 vai explicar como os clientes criam as chaves da conversa.

#### Ações durante a fala

Iniciar o servidor diante da turma e conectar três clientes. Operar todos os terminais nesta etapa, mantendo uma única pessoa falando.

Executar a conversa manual, o cenário e2e e o cenário framing na ordem abaixo. Aguardar os resultados reais antes de descrevê-los como sucesso.

Passar a fala uma única vez, ao terminar o slide 4. A Pessoa 2 continua até o encerramento.

#### Passos da demonstração manual

No terminal Servidor, iniciar o relay diante da turma:

```bash
.venv/bin/python -m src.server.main
```

Nos terminais A, B e C, executar o comando abaixo uma vez em cada terminal:

```bash
.venv/bin/python -m src.client.main
```

Em A, usar /peers, conferir o UUID de B e selecionar B com /to seguido do número real da lista. Digitar “Olá, B. Esta mensagem é para você.” Em B, confirmar a recepção, selecionar A pela sua própria lista e responder “Recebi, A.” Mostrar que C não recebeu a conversa. Depois, em A, selecionar C e enviar “Agora a mensagem é para C.” Conferir a chegada em C.

Os números de /peers podem ser diferentes em cada tela. A confirmação “enviada” indica envio ao relay. A tela do destinatário confirma a recepção. Não afirmar que o simples fato de C não receber prova a impossibilidade de decifrar: essa verificação vem no cenário E2E.

#### Validação do destinatário e framing

No terminal Testes, executar um cenário por vez:

```bash
.venv/bin/python -m scripts.demonstrar_falhas --cenario e2e
```

```bash
.venv/bin/python -m scripts.demonstrar_falhas --cenario framing
```

Resultados esperados: PASSOU E2E e PASSOU FRAMING. O primeiro verifica troca nos dois sentidos e rejeição da tentativa de decifragem por C. O segundo verifica a desconexão da conexão ofensora e a continuidade das legítimas. Cada cenário inicia outro ambiente local e encerra seus próprios recursos. O servidor da conversa manual permanece separado.

## Pessoa 2

### Slide 5 X25519 e derivação das chaves

Responsável: Pessoa 2. Tempo acumulado: 6:30 a 8:00.

#### Fala sugerida

Cada conexão gera um par X25519 efêmero. A chave privada fica no cliente. A combina sua privada com a pública de B, e B combina sua privada com a pública de A. Os dois obtêm o mesmo segredo Z, sem enviá-lo pela rede.

Na função derive_peer_keys, exchange calcula Z. O HKDF-Extract usa HMAC-SHA256 com o salt comum do par, de 16 bytes. O HKDF-Expand usa os labels A2B e B2A para derivar duas chaves AES de 16 bytes. Uma cifra os envios de A para B, e a outra os envios de B para A. A ordem dos UUIDs define quem é A e quem é B.

Cada entrada de peer guarda a chave pública, key_send, key_recv, os IVs e os contadores de envio e recepção. seq_send começa em zero e seq_recv em menos um. Z e PRK são intermediários e não ficam guardados na tabela. O IV de recepção é aprendido do primeiro frame com tag válida, para corresponder ao IV de envio do outro cliente.

#### Ações durante a fala

Abrir derive_peer_keys. Apontar exchange, HMAC e as duas chamadas HKDFExpand. Explicar como as direções combinam.

Mostrar rapidamente os campos de PeerCipher para relacionar o código ao estado por peer. Voltar aos slides.

#### Código para mostrar

src/client/crypto.py — derive_peer_keys, linhas 19 a 38. X25519, HKDF-Extract e HKDF-Expand com labels por direção.

src/client/crypto.py — PeerCipher, linhas 42 a 79. Chaves, IVs e contadores separados para cada peer.

### Slide 6 AES-128-GCM e proteção das mensagens

Responsável: Pessoa 2. Tempo acumulado: 8:00 a 9:30.

#### Fala sugerida

O AES-128-GCM cifra o texto e produz uma tag de 16 bytes. O frame também contém nonce, remetente, destinatário e contador. Os IDs e o contador entram como AAD: continuam visíveis, mas a tag detecta alterações nesses campos. A mensagem aceita até 4096 bytes UTF-8.

Em encrypt_message, reservamos o contador antes da cifragem. O nonce tem quatro bytes de prefixo aleatório por direção e oito bytes de contador big-endian. Ele não pode se repetir com a mesma chave. O contador e as chaves são próprios de cada par e direção.

Em decrypt_message, o cliente verifica IDs, contador, IV e tag. Rejeita um contador já aceito e só atualiza o estado depois de autenticar. Isso impede um frame adulterado com contador alto de avançar o estado. Na reconexão, o cliente faz um novo registro, gera novas chaves e descarta o estado anterior. O mesmo UUID ainda ativo é recusado.

#### Ações durante a fala

Abrir encrypt_message e apontar reserva do contador, construção do nonce, AAD e AESGCM.encrypt.

Abrir decrypt_message e apontar a rejeição de replay, AESGCM.decrypt e a atualização de seq_recv depois da autenticação. Voltar aos slides.

#### Código para mostrar

src/client/crypto.py — encrypt_message, linhas 53 a 62. Nonce único, AAD, limite de texto e cifragem.

src/client/crypto.py — decrypt_message, linhas 64 a 79. Validação de replay e tag antes de atualizar o estado.

### Slide 7 Testes e garantias de segurança

Responsável: Pessoa 2. Tempo acumulado: 9:30 a 12:00.

#### Fala sugerida

Vou executar o cenário de adulteração. Ele altera um bit do frame e verifica a rejeição pela tag GCM. Depois, o frame original é aceito, mostrando que a tentativa inválida não alterou o contador de recepção.

Agora executo o replay: o script envia novamente um frame já aceito. A tag ainda é legítima, mas o contador permite rejeitar a repetição. Esse resultado mostra por que precisamos da autenticação e do controle de sequência.

Para encerrar, AES-GCM garante confidencialidade e integridade do conteúdo. O certificado pinado e RSA-PSS autenticam o servidor. Os contadores bloqueiam replay. X25519 efêmero oferece sigilo perfeito: depois de descartar as chaves efêmeras antigas, comprometer futuramente apenas a chave RSA não permite recuperar conversas passadas.

Nosso modelo confia no servidor para distribuir as chaves públicas corretas. UUID não comprova identidade pessoal. IDs, tamanhos e padrões de tráfego ficam visíveis. Não há ratchet por mensagem nem garantia de apagar fisicamente todas as cópias de memória em Python. Isso encerra a apresentação. Obrigado!

#### Ações durante a fala

Executar adulteracao e aguardar PASSOU ADULTERAÇÃO. Executar replay e aguardar PASSOU REPLAY.

Fazer o encerramento neste mesmo slide, incluindo o sigilo perfeito e os limites. Não é necessário voltar a fala à Pessoa 1.

#### Comandos dos testes finais

```bash
.venv/bin/python -m scripts.demonstrar_falhas --cenario adulteracao
```

```bash
.venv/bin/python -m scripts.demonstrar_falhas --cenario replay
```

Resultados esperados: PASSOU ADULTERAÇÃO e PASSOU REPLAY. Aguardar a saída antes de dizer que o teste passou. Os scripts manipulam frames em memória, usando um relay TCP real e três clientes novos. Não atacam o servidor manual.

#### Encerramento dos programas

Após as perguntas, usar /quit nos três clientes e Ctrl+C no servidor. Os cenários automáticos já encerram seus próprios clientes e servidor.

#### Se uma demonstração falhar

Dizer: “Este cenário não concluiu agora. O comportamento esperado é este, mas precisamos verificar a execução.” Conferir endereço, porta, certificado e disponibilidade de TCP local. Não desativar o pinning nem afirmar que um resultado esperado foi observado.

Referência: definição original do Trabalho Prático 3, seções Checklist para a apresentação e Especificações operacionais e critérios de avaliação. As funções e o comportamento descritos correspondem ao código local do projeto.

---

## Adendo para o Trabalho Prático 4 (TLS 1.3 + Google OAuth 2.0 / OIDC)

Na apresentação do TP4, além do protocolo E2E do TP3, demonstrar os cinco pontos da Seção 7 do enunciado:

### 1. Login Google, TLS 1.3, handshake ECDHE e troca E2E ao vivo
1. Iniciar o servidor em modo TP4 (`TLS 1.3 + Google OIDC`), com `.env` preenchido e certificado Let's Encrypt ativo:
   ```bash
   .venv/bin/python -m src.server.main
   ```
2. Conectar dois clientes (ex.: em terminais separados no Linux/WSL):
   ```bash
   .venv/bin/python -m src.client.main
   ```
   - Cada cliente valida primeiro o certificado RSA pinado (`--cert`), abre o navegador para login Google (`Authorization Code + PKCE S256`, escopos `openid email profile`), envia o ID Token JWT no frame `AUTH` dentro do túnel TLS 1.3 e recebe `AUTH_OK` com seu e-mail verificado.
   - Em seguida ocorre o handshake `REGISTER` / `WELCOME` (RSA-PSS) + `PEER` + derivação `X25519` / `HKDF-SHA256` dentro do próprio túnel TLS 1.3.
   - Trocar mensagens entre os clientes com `/peers`, `/to 1` ou `/send` e mostrar a recepção íntegra no destinatário.

### 2. Evidência ao vivo de proteção de metadados e não decifragem (item 2.2)
- **TLS 1.3 protege metadados:** capturar o tráfego da porta `8888` durante a conexão e o envio de mensagens (por exemplo, com `tcpdump` no servidor/WSL ou Wireshark filtrando `tcp.port == 8888`):
  ```bash
  sudo tcpdump -i any -X port 8888
  ```
  Mostrar que apenas o `ClientHello`/`ServerHello` (com SNI do hostname) aparece no início e, depois disso, todo o conteúdo — `AUTH` (ID Token/e-mail), `REGISTER` (`client_id`, `pk_C`), `WELCOME`/`PEER` (`salt`) e tamanhos dos frames — trafega cifrado em registros TLS 1.3 (`Application Data`).
- **Servidor não decifra mensagens E2E:** exibir os logs no terminal do servidor (`relay: autenticado email=...`, `relay: conectado client_id=...`, `relay: encaminhado client_id=... bytes=...`) e apontar [`RelayServer.relay`](../src/server/main.py) mostrando que o relay encaminha o payload cifrado sem possuir chaves privadas X25519 nem chaves AES.

### 3. Evidência de rejeição sem autenticação e demonstração automatizada
- No cenário automatizado do TP4, executar:
  ```bash
  .venv/bin/python -m scripts.demonstrar_falhas --cenario tp4
  ```
  Saída esperada: `PASSOU TP4 TLS+OIDC+E2E`, `PASSOU TP4 SEM TLS`, `PASSOU TP4 SEM AUTH` e `PASSOU TP4 POLÍTICAS OIDC` (token expirado, e-mail bloqueado, domínio fora da política e limite de conexões por usuário).
- Opcionalmente ao vivo, mostrar nos logs do servidor `relay: rejeitado motivo=...` ao tentar conectar sem TLS, sem `AUTH` ou com usuário bloqueado em `BLOCKED_EMAILS`.


