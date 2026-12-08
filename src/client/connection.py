"""Cliente programável usado pela CLI, pelos testes e pela demonstração."""
import asyncio
import uuid
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from src.client.crypto import public_bytes
from src.client.handshake import verify_welcome
from src.client.peers import PeerDirectory
from src.common.framing import ProtocolError, read_frame, write_frame
from src.common.protocol import (
    Kind, PEER_INFO, REGISTER, decode_auth_ok, encode_auth, pack, parse_e2e, unpack, validate_id,
)
from src.server.identity import verify_control


@dataclass
class ReceivedMessage:
    sender_id: bytes
    text: str


class SecureClient:
    def __init__(self, client_id=None):
        self.client_id = validate_id(client_id or uuid.uuid4().bytes)
        self.directory = None
        self.writer = None
        self.receiver = None
        self.write_lock = asyncio.Lock()
        # As filas separam mensagens recebidas dos avisos para a interface.
        self.messages = asyncio.Queue(maxsize=100)
        self.events = asyncio.Queue(maxsize=100)
        self.closed = asyncio.Event()
        self.closed.set()
        self.seq_control_recv = -1
        self.server_key = None
        self.context = None
        self.auth = None

    @property
    def peers(self):
        return self.directory.entries if self.directory else {}

    def event(self, kind, value):
        # Telemetria da interface é limitada; eventos não contêm material secreto.
        if self.events.full():
            self.events.get_nowait()
        self.events.put_nowait((kind, value))

    async def connect(self, host, port, pinned_certificate, *, tls_context=None, auth_credentials=None):
        if self.writer is not None:
            raise ProtocolError('cliente já conectado; encerre antes de reconectar')
        self.messages = asyncio.Queue(maxsize=100)
        self.events = asyncio.Queue(maxsize=100)
        self.seq_control_recv = -1
        # Cada conexão, inclusive uma reconexão, gera uma nova chave efêmera.
        private = X25519PrivateKey.generate()
        self.directory = PeerDirectory(self.client_id, private)
        public = public_bytes(private)
        self.closed.clear()
        try:
            # Etapa 1 (TP4 - Transporte): abre TCP já negociando TLS 1.3; server_hostname ativa SNI e validação do domínio.
            open_kwargs = {'ssl': tls_context, 'server_hostname': host} if tls_context is not None else {}
            reader, self.writer = await asyncio.wait_for(asyncio.open_connection(host, port, **open_kwargs), 10)
            if auth_credentials is not None:
                # Etapa 2 (TP4 - OIDC): dentro do túnel TLS, envia ID Token + nonce e aguarda AUTH_OK do servidor.
                self.auth = auth_credentials.as_dict()
                auth_frame = pack(Kind.AUTH, encode_auth(auth_credentials.id_token, auth_credentials.nonce))
                await write_frame(self.writer, auth_frame, self.write_lock)
                auth_kind, auth_payload = unpack(await asyncio.wait_for(read_frame(reader), 10))
                if auth_kind != Kind.AUTH_OK:
                    raise ProtocolError('autenticação OIDC rejeitada pelo servidor')
                # Usa o e-mail já verificado pelo servidor via JWKS como fonte de verdade.
                verified_email = decode_auth_ok(auth_payload)
                if verified_email:
                    self.auth['email'] = verified_email
            # Etapa 3 (TP3 dentro do túnel TLS): registra UUID + chave pública efêmera X25519 (agora ocultos no fio).
            await write_frame(self.writer, pack(Kind.REGISTER, REGISTER.pack(self.client_id, public)), self.write_lock)
            kind, payload = unpack(await asyncio.wait_for(read_frame(reader), 10))
            if kind != Kind.WELCOME:
                raise ProtocolError('resposta de registro inválida')
            # Defesa em profundidade: valida também a assinatura RSA do servidor (TP3) além do certificado TLS.
            self.server_key, self.context = verify_welcome(payload, pinned_certificate, self.client_id, public)
            self.receiver = asyncio.create_task(self.receive_loop(reader))
        except BaseException:
            await self.close()
            raise

    async def close(self):
        writer, self.writer = self.writer, None
        if writer:
            writer.close()
        receiver, self.receiver = self.receiver, None
        if receiver and receiver is not asyncio.current_task():
            receiver.cancel()
            await asyncio.gather(receiver, return_exceptions=True)
        if writer:
            try:
                await writer.wait_closed()
            except (ConnectionError, OSError):
                pass
        if self.directory:
            self.directory.clear()
        self.server_key = None
        self.context = None
        self.auth = None
        self.closed.set()

    async def wait_for_peer(self, peer_id, timeout=5):
        return await self.directory.wait_for(peer_id, timeout)

    async def send_payload(self, payload):
        """Transmite frame já cifrado; os testes também a usam para bitflip/replay."""
        if self.writer is None or self.closed.is_set():
            raise ProtocolError('conexão encerrada')
        await write_frame(self.writer, pack(Kind.E2E, payload), self.write_lock)

    async def send_message(self, recipient, text):
        if recipient not in self.peers:
            raise ProtocolError('destinatário indisponível')
        # A cifragem acontece antes de o conteúdo chegar ao servidor.
        payload = self.peers[recipient].encrypt_message(text.encode('utf-8'))
        await self.send_payload(payload)
        return payload  # Frame em memória para testes; nunca é impresso nem persistido.

    async def receive_message(self, timeout=5):
        return await asyncio.wait_for(self.messages.get(), timeout)

    def accept_e2e(self, payload):
        try:
            # O remetente identifica qual estado e chave de recepção usar.
            _, sender, _, _, _ = parse_e2e(payload)
            if sender not in self.peers:
                raise ProtocolError('peer desconhecido')
            plaintext = self.peers[sender].decrypt_message(payload)
            try:
                text = plaintext.decode('utf-8')
            except UnicodeDecodeError as exc:
                raise ProtocolError('texto UTF-8 inválido') from exc
        except ProtocolError as exc:
            self.event('rejected', str(exc))
            return

        # Mensagem inválida é descartada acima; sobrecarga encerra a conexão.
        if self.messages.full():
            raise ProtocolError('fila de mensagens cheia')
        self.messages.put_nowait(ReceivedMessage(sender, text))

    def accept_control(self, kind, payload):
        """Autentica o controle antes de alterar o diretório e seu contador."""
        if kind not in (Kind.PEER, Kind.LEFT, Kind.ERROR):
            raise ProtocolError('controle inesperado')
        # Verifica assinatura, destinatário, sessão e contador antes de aplicar.
        seq, data = verify_control(self.server_key, kind, payload, self.client_id,
                                   self.context, self.seq_control_recv)
        if kind == Kind.PEER:
            if len(data) != PEER_INFO.size:
                raise ProtocolError('anúncio de peer inválido')
            peer, public, salt = PEER_INFO.unpack(data)
            # Cada par mantém suas próprias chaves e contadores.
            self.directory.install(peer, public, salt)
            self.event('joined', peer)
        elif kind == Kind.LEFT:
            validate_id(data)
            # Ao sair um cliente, seu estado de conversa é descartado.
            self.directory.remove(data)
            self.event('left', data)
        else:
            # Erros administrativos são códigos fixos, não conteúdo da conversa.
            self.event('error', 'destinatário indisponível')
        self.seq_control_recv = seq

    async def receive_loop(self, reader):
        try:
            while True:
                kind, payload = unpack(await read_frame(reader))
                # Mensagens E2E e avisos administrativos têm validações distintas.
                if kind == Kind.E2E:
                    self.accept_e2e(payload)
                else:
                    self.accept_control(kind, payload)
        except asyncio.IncompleteReadError:
            self.event('closed', 'servidor desconectado')
        except (ProtocolError, ConnectionError, OSError, TimeoutError) as exc:
            reason = str(exc) if isinstance(exc, ProtocolError) else 'conexão interrompida'
            self.event('closed', reason)
        finally:
            self.directory.clear()
            if self.writer:
                self.writer.close()
            self.closed.set()
