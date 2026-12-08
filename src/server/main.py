"""Servidor relay: conhece chaves públicas, jamais chaves AES dos clientes."""
import argparse
import asyncio
import logging
import os
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from src.common.env import load_env_file
from src.common.framing import FRAME_TIMEOUT, ProtocolError, read_frame, write_frame
from src.common.protocol import (
    Kind, PEER_INFO, REGISTER, decode_auth, encode_auth_ok, pack, parse_e2e, unpack, validate_id,
)
from src.common.tls import TLSConfigError, build_server_tls_context
from src.server.auth import AuthorizationPolicy, GoogleTokenValidator
from src.server.identity import ServerIdentity, context_id

LOG = logging.getLogger('relay')


@dataclass
class Session:
    client_id: bytes
    public_key: bytes
    writer: asyncio.StreamWriter = field(repr=False)
    context: bytes = field(repr=False)
    salt: bytes = field(repr=False)
    # TP4: associa o client_id (UUIDv4 da sessão) à identidade real verificada pelo Google.
    google_sub: str = ''
    email: str = ''
    seq_send: int = 0
    seq_recv: int = -1  # Reservado para futuros controles autenticados cliente -> servidor.
    write_lock: asyncio.Lock = field(default_factory=asyncio.Lock, repr=False)
    control_lock: asyncio.Lock = field(default_factory=asyncio.Lock, repr=False)


class RelayServer:
    def __init__(self, identity, *, max_clients=20, tls_context=None, token_validator=None, auth_policy=None):
        if max_clients < 1:
            raise ValueError('max_clients deve ser positivo')
        self.identity = identity
        self.max_clients = max_clients
        self.tls_context = tls_context
        self.token_validator = token_validator
        self.auth_policy = auth_policy or AuthorizationPolicy()
        # Cada sessão guarda dados de roteamento, não chaves AES dos clientes.
        self.sessions = {}
        # Protege a lista durante entrada, saída e anúncios de clientes.
        self.membership_lock = asyncio.Lock()
        self.connections = set()
        self.tasks = set()
        self.listener = None
        self.closing = False

    async def start(self, host='127.0.0.1', port=8888):
        self.listener = await asyncio.start_server(self.handle, host, port, ssl=self.tls_context)
        return self.listener.sockets[0].getsockname()[1]

    async def close(self):
        self.closing = True
        if self.listener:
            self.listener.close()
        for writer in list(self.connections):
            # close() tenta escoar o buffer e pode nunca concluir se o peer não lê.
            # No encerramento do relay não há garantia de entrega pendente.
            writer.transport.abort()
        if self.tasks:
            await asyncio.gather(*list(self.tasks), return_exceptions=True)
        # Em Python 3.12+, wait_closed também aguarda transportes ativos.
        # Fechá-los antes evita bloquear o encerramento com clientes conectados.
        if self.listener:
            await self.listener.wait_closed()

    async def send_control(self, session, kind, data):
        # O lock engloba reservar contador, assinar e escrever, preservando a ordem.
        async with session.control_lock:
            seq = session.seq_send
            session.seq_send += 1
            body = self.identity.control(kind, session.client_id, session.context, seq, data)
            await write_frame(session.writer, body, session.write_lock)

    async def notify(self, session, kind, data):
        try:
            await self.send_control(session, kind, data)
        except (ConnectionError, OSError, TimeoutError, ProtocolError):
            session.writer.transport.abort()

    async def authenticate(self, reader, writer):
        """Valida o ID Token Google e aplica a política de autorização antes do TP3."""
        # O primeiro frame após o handshake TLS deve obrigatoriamente ser Kind.AUTH.
        body = await asyncio.wait_for(read_frame(reader), FRAME_TIMEOUT)
        kind, payload = unpack(body)
        if kind != Kind.AUTH:
            raise ProtocolError('autenticação obrigatória')
        id_token, nonce = decode_auth(payload)
        # Executa em thread pois a consulta às chaves JWKS do Google usa I/O síncrono.
        user = await asyncio.to_thread(self.token_validator.validate, id_token, nonce)
        self.auth_policy.check_user(user)
        # Checagem inicial de limite de sessões por google_sub (revalidada atomicamente no register).
        async with self.membership_lock:
            active = sum(1 for s in self.sessions.values() if s.google_sub == user.google_sub)
            self.auth_policy.check_connection_limit(active)
        await write_frame(writer, pack(Kind.AUTH_OK, encode_auth_ok(user.email)), asyncio.Lock())
        LOG.info('autenticado email=%s', user.email)
        return user

    async def register(self, reader, writer, *, user=None):
        body = await asyncio.wait_for(read_frame(reader), FRAME_TIMEOUT)
        kind, payload = unpack(body)
        if kind != Kind.REGISTER or len(payload) != REGISTER.size:
            raise ProtocolError('registro inválido')
        client_id, public = REGISTER.unpack(payload)
        validate_id(client_id)
        try:
            # Rejeita pontos de baixa ordem antes de anunciar uma chave aos clientes.
            X25519PrivateKey.generate().exchange(X25519PublicKey.from_public_bytes(public))
        except ValueError as exc:
            raise ProtocolError('chave pública inválida') from exc
        salt = os.urandom(16)
        session = Session(
            client_id=client_id,
            public_key=public,
            writer=writer,
            context=context_id(client_id, public, salt),
            salt=salt,
            google_sub=user.google_sub if user else '',
            email=user.email if user else '',
        )
        async with self.membership_lock:
            if user is not None:
                # Revalida o limite sob o lock para evitar condição de corrida entre duas conexões simultâneas.
                active = sum(1 for s in self.sessions.values() if s.google_sub == user.google_sub)
                self.auth_policy.check_connection_limit(active)
            if client_id in self.sessions:
                raise ProtocolError('UUID já conectado')
            # WELCOME autentica o servidor antes dos anúncios de outros clientes.
            await write_frame(writer, pack(Kind.WELCOME, self.identity.welcome(client_id, public, salt)),
                              session.write_lock)
            existing = list(self.sessions.values())
            self.sessions[client_id] = session
            for peer in existing:
                # Os dois clientes precisam do mesmo salt para derivar suas chaves.
                pair_salt = os.urandom(16)
                # O novo cliente aprende o peer antes que esse peer possa enviar para ele.
                await self.notify(session, Kind.PEER, PEER_INFO.pack(peer.client_id, peer.public_key, pair_salt))
                await self.notify(peer, Kind.PEER, PEER_INFO.pack(client_id, public, pair_salt))
        LOG.info('conectado client_id=%s email=%s', client_id.hex(), session.email or 'anonimo')
        return session

    async def relay(self, session, payload):
        _, sender, recipient, _, _ = parse_e2e(payload)
        # A conexão só pode encaminhar mensagens com seu próprio UUID.
        if sender != session.client_id:
            raise ProtocolError('remetente incompatível com conexão')
        peer = self.sessions.get(recipient)
        if peer is None:
            await self.send_control(session, Kind.ERROR, b'destinatario indisponivel')
            return
        try:
            # Encaminha o corpo cifrado sem ter acesso ao texto da conversa.
            await write_frame(peer.writer, pack(Kind.E2E, payload), peer.write_lock)
            LOG.info('encaminhado client_id=%s bytes=%d', sender.hex(), len(payload))
        except (ConnectionError, OSError, TimeoutError):
            peer.writer.transport.abort()
            await self.send_control(session, Kind.ERROR, b'destinatario indisponivel')

    async def handle(self, reader, writer):
        if self.closing:
            writer.transport.abort()
            return
        # Conta também conexões aceitas que ainda não concluíram o registro.
        if len(self.connections) >= self.max_clients:
            writer.close()
            await writer.wait_closed()
            return
        self.connections.add(writer)
        task = asyncio.current_task()
        self.tasks.add(task)
        session = None
        try:
            # Máquina de estados rígida da conexão: TLS (em start_server) -> AUTH -> REGISTER -> somente E2E.
            user = await self.authenticate(reader, writer) if self.token_validator is not None else None
            session = await self.register(reader, writer, user=user)
            while True:
                kind, payload = unpack(await read_frame(reader))
                # Após o registro, o cliente só envia frames de conversa.
                if kind != Kind.E2E:
                    raise ProtocolError('tipo não permitido após registro')
                await self.relay(session, payload)
        except asyncio.IncompleteReadError:
            pass
        except (ProtocolError, ConnectionError, OSError, TimeoutError) as exc:
            # Todas as mensagens de ProtocolError são constantes locais, sem payload.
            reason = str(exc) if isinstance(exc, ProtocolError) else 'conexão interrompida'
            LOG.info('rejeitado motivo=%s', reason)
        finally:
            # Uma segunda conexão recusada não pode remover a primeira com mesmo UUID.
            async with self.membership_lock:
                if session is not None and self.sessions.get(session.client_id) is session:
                    del self.sessions[session.client_id]
                    for peer in list(self.sessions.values()):
                        await self.notify(peer, Kind.LEFT, session.client_id)
                    LOG.info('desconectado client_id=%s', session.client_id.hex())
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), FRAME_TIMEOUT)
            except TimeoutError:
                writer.transport.abort()
            except (ConnectionError, OSError):
                pass
            finally:
                self.connections.discard(writer)
                self.tasks.discard(task)


async def run(args):
    identity = ServerIdentity.load(args.key, args.cert)
    tls_context = None
    token_validator = None
    auth_policy = AuthorizationPolicy.from_env(
        allowed_domains=args.allowed_domains,
        blocked_emails=args.blocked_emails,
        max_connections_per_user=args.max_connections_per_user,
    )
    if not args.legacy_no_tp4:
        if not args.tls_cert or not args.tls_key:
            raise TLSConfigError('Informe --tls-cert e --tls-key (ou TLS_CERT_PATH e TLS_KEY_PATH no .env).')
        if not args.google_client_id:
            raise ValueError('Informe --google-client-id (ou GOOGLE_CLIENT_ID no .env).')
        tls_context = build_server_tls_context(args.tls_cert, args.tls_key)
        validator_kwargs = {'jwks_url': args.jwks_url} if args.jwks_url else {}
        token_validator = GoogleTokenValidator(args.google_client_id, **validator_kwargs)

    server = RelayServer(
        identity,
        max_clients=args.max_clients,
        tls_context=tls_context,
        token_validator=token_validator,
        auth_policy=auth_policy,
    )
    port = await server.start(args.host, args.port)
    mode = 'TLS 1.3 + Google OIDC' if not args.legacy_no_tp4 else 'modo legado TP3 (sem TLS/OIDC)'
    print(f'Servidor relay em {args.host}:{port}. Modo: {mode}. Limite: {args.max_clients} clientes.', flush=True)
    try:
        # start_server já está aceitando conexões. Esperar aqui permite que nosso
        # finally feche os clientes antes de wait_closed, inclusive ao receber Ctrl+C.
        await asyncio.Future()
    finally:
        await server.close()


def main():
    load_env_file()
    parser = argparse.ArgumentParser(description='Servidor de mensageria segura E2E (TLS 1.3 + Google OIDC).')
    parser.add_argument('--host', default=os.environ.get('SERVER_HOST') or '127.0.0.1')
    parser.add_argument('--port', type=int, default=int(os.environ.get('SERVER_PORT') or '8888'))
    parser.add_argument('--key', default=os.environ.get('SERVER_IDENTITY_KEY') or 'certs/server.key')
    parser.add_argument('--cert', default=os.environ.get('SERVER_IDENTITY_CERT') or 'certs/server.crt')
    parser.add_argument('--tls-cert', default=os.environ.get('TLS_CERT_PATH'),
                        help='Certificado TLS Let\'s Encrypt (fullchain.pem)')
    parser.add_argument('--tls-key', default=os.environ.get('TLS_KEY_PATH'),
                        help='Chave privada TLS Let\'s Encrypt (privkey.pem)')
    parser.add_argument('--google-client-id', default=os.environ.get('GOOGLE_CLIENT_ID'),
                        help='Client ID da aplicação OAuth 2.0 no Google Cloud')
    parser.add_argument('--jwks-url', default=os.environ.get('GOOGLE_JWKS_URL'),
                        help='URL JWKS alternativa (padrão: JWKS oficial do Google)')
    parser.add_argument('--allowed-domains', default=None,
                        help='Domínios de e-mail permitidos separados por vírgula')
    parser.add_argument('--blocked-emails', default=None,
                        help='E-mails bloqueados separados por vírgula')
    parser.add_argument('--max-connections-per-user', type=int, default=None,
                        help='Limite de conexões simultâneas por usuário Google (0 = ilimitado)')
    parser.add_argument('--max-clients', type=int, default=20)
    parser.add_argument('--legacy-no-tp4', action='store_true',
                        help='Desativa TLS 1.3 e OIDC (apenas para testes legados do TP3)')
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format='%(name)s: %(message)s')
    try:
        asyncio.run(run(args))
    except KeyboardInterrupt:
        pass
    except (OSError, ValueError, ProtocolError) as exc:
        parser.exit(1, f'Falha ao iniciar servidor: {exc}\n')


if __name__ == '__main__':
    main()
