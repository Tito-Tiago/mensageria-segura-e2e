"""Testes de integração completos do TP4: TLS 1.3 + Google OIDC + E2E do TP3."""
import asyncio
import logging
import ssl
import time
import uuid

import pytest
import pytest_asyncio
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from src.client.auth import AuthCredentials
from src.client.connection import SecureClient
from src.client.crypto import public_bytes
from src.common.framing import ProtocolError, read_frame, write_frame
from src.common.protocol import Kind, REGISTER, pack
from src.common.tls import build_client_tls_context, build_server_tls_context
from src.server.auth import AuthorizationPolicy, GoogleTokenValidator
from src.server.identity import ServerIdentity
from src.server.main import RelayServer
from tests.test_auth import FakeJWKSClient, make_rsa_pair, sign_google_id_token
from tests.test_tls import generate_ca_and_server_certs

TEST_CLIENT_ID = 'tp4-test.apps.googleusercontent.com'


@pytest_asyncio.fixture
async def tp4_system(tmp_path):
    ca_path, tls_cert, tls_key = generate_ca_and_server_certs(tmp_path, hostname='localhost')
    jwt_priv, jwt_pub = make_rsa_pair()

    server = RelayServer(
        ServerIdentity.generate(),
        tls_context=build_server_tls_context(tls_cert, tls_key),
        token_validator=GoogleTokenValidator(TEST_CLIENT_ID, jwks_client=FakeJWKSClient(jwt_pub)),
        auth_policy=AuthorizationPolicy(
            blocked_emails=frozenset({'bloqueado@exemplo.com'}),
            max_connections_per_user=2,
        ),
    )
    port = await server.start(host='127.0.0.1', port=0)
    client_tls = build_client_tls_context(ca_file=ca_path)
    clients = []

    def make_credentials(email, sub, *, nonce='nonce-ok', **token_overrides):
        token = sign_google_id_token(
            jwt_priv,
            client_id=TEST_CLIENT_ID,
            sub=sub,
            email=email,
            nonce=nonce,
            **token_overrides,
        )
        return AuthCredentials(id_token=token, email=email, google_sub=sub, nonce=nonce)

    async def connect_user(email, sub, **token_overrides):
        client = SecureClient()
        clients.append(client)
        creds = make_credentials(email, sub, **token_overrides)
        await client.connect(
            'localhost',
            port,
            server.identity.certificate,
            tls_context=client_tls,
            auth_credentials=creds,
        )
        return client

    yield server, port, client_tls, make_credentials, connect_user
    await asyncio.gather(*(c.close() for c in clients))
    await server.close()


async def test_fluxo_completo_tls_oidc_e2e(tp4_system, caplog):
    server, _, _, _, connect_user = tp4_system
    caplog.set_level(logging.INFO, logger='relay')

    alice = await connect_user('alice@exemplo.com', 'sub-alice')
    bob = await connect_user('bob@exemplo.com', 'sub-bob')
    await asyncio.gather(alice.wait_for_peer(bob.client_id), bob.wait_for_peer(alice.client_id))

    # Verifica associação entre identidade Google e sessão TP3 no servidor.
    assert server.sessions[alice.client_id].google_sub == 'sub-alice'
    assert server.sessions[alice.client_id].email == 'alice@exemplo.com'
    assert alice.auth['email'] == 'alice@exemplo.com'
    assert alice.auth['google_sub'] == 'sub-alice'

    # Troca de mensagens E2E continua funcionando dentro do túnel TLS.
    secret_text = 'MENSAGEM_SECRETA_TP4_E2E'
    await alice.send_message(bob.client_id, secret_text)
    received = await bob.receive_message()
    assert received.sender_id == alice.client_id
    assert received.text == secret_text

    # Servidor jamais registra texto plano nem o ID Token em log.
    assert secret_text not in caplog.text
    assert alice.auth['id_token'] not in caplog.text


async def test_cliente_nao_autenticado_e_rejeitado(tp4_system):
    server, port, client_tls, _, _ = tp4_system
    # Tenta pular o frame AUTH enviando REGISTER diretamente no túnel TLS.
    reader, writer = await asyncio.open_connection('127.0.0.1', port, ssl=client_tls, server_hostname='localhost')
    try:
        cid = uuid.uuid4().bytes
        pub = public_bytes(X25519PrivateKey.generate())
        await write_frame(writer, pack(Kind.REGISTER, REGISTER.pack(cid, pub)), asyncio.Lock())
        with pytest.raises(asyncio.IncompleteReadError):
            await asyncio.wait_for(read_frame(reader), 2)
        assert not server.sessions
    finally:
        writer.close()
        await writer.wait_closed()


async def test_token_expirado_e_usuario_bloqueado_sao_rejeitados(tp4_system):
    _, _, _, _, connect_user = tp4_system
    with pytest.raises((asyncio.IncompleteReadError, ProtocolError, ConnectionError)):
        await connect_user('expirado@exemplo.com', 'sub-exp', exp=int(time.time()) - 120)

    with pytest.raises((asyncio.IncompleteReadError, ProtocolError, ConnectionError)):
        await connect_user('bloqueado@exemplo.com', 'sub-ban')


async def test_limite_de_conexoes_por_usuario_google(tp4_system):
    _, _, _, _, connect_user = tp4_system
    await connect_user('alice@exemplo.com', 'sub-alice')
    await connect_user('alice@exemplo.com', 'sub-alice')
    # Terceira conexão do mesmo google_sub deve ser rejeitada (limite = 2).
    with pytest.raises((asyncio.IncompleteReadError, ProtocolError, ConnectionError)):
        await connect_user('alice@exemplo.com', 'sub-alice')


async def test_conexao_tcp_sem_tls_e_rejeitada(tp4_system):
    _, port, _, _, _ = tp4_system
    reader, writer = await asyncio.open_connection('127.0.0.1', port)
    try:
        writer.write(b'texto claro sem TLS')
        await writer.drain()
        data = await asyncio.wait_for(reader.read(), 2)
        assert data == b'' or b'\x15\x03' in data  # TLS alert ou fechamento imediato
    finally:
        writer.close()
        await writer.wait_closed()
