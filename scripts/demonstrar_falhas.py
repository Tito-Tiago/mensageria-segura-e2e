"""Demonstrações com relay TCP real e frames manipulados apenas em memória."""
import argparse
import asyncio
import datetime as dt
import struct
import tempfile
import time
import uuid
from pathlib import Path
from types import SimpleNamespace

import jwt
from cryptography import x509
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from src.client.auth import AuthCredentials
from src.client.connection import SecureClient
from src.client.crypto import public_bytes
from src.common.framing import ProtocolError, read_frame, write_frame
from src.common.protocol import Kind, REGISTER, aad, pack, parse_e2e
from src.common.tls import build_client_tls_context, build_server_tls_context
from src.server.auth import AuthorizationPolicy, GoogleTokenValidator
from src.server.identity import ServerIdentity
from src.server.main import RelayServer


async def next_event(client, kind):
    async with asyncio.timeout(5):
        while True:
            event, value = await client.events.get()
            if event == kind:
                return value


class _DemoJWKSClient:
    """Stub local de JWKS para validar ID Tokens assinados na demo offline sem acessar o Google."""

    def __init__(self, public_key):
        self._key = SimpleNamespace(key=public_key)

    def get_signing_key_from_jwt(self, token):
        return self._key


def _demo_tls_certs(base_dir):
    """Gera uma CA temporária + certificado do servidor (SAN=localhost) para exercitar TLS 1.3 offline."""
    now = dt.datetime.now(dt.timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Demo CA TP4')])
    ca_ski = x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key())
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False),
            critical=True,
        )
        .add_extension(ca_ski, critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    srv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    srv_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'localhost')])
    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(srv_name)
        .issuer_name(ca_name)
        .public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(True, False, True, False, False, False, False, False, False),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(srv_key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski), critical=False)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost')]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    ca_path = base_dir / 'ca.pem'
    cert_path = base_dir / 'fullchain.pem'
    key_path = base_dir / 'privkey.pem'
    ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    cert_path.write_bytes(
        srv_cert.public_bytes(serialization.Encoding.PEM) + ca_cert.public_bytes(serialization.Encoding.PEM)
    )
    key_path.write_bytes(
        srv_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    return ca_path, cert_path, key_path


def _demo_id_token(private_key, client_id, sub, email, *, exp_offset=600, nonce='demo-nonce'):
    now = int(time.time())
    payload = {
        'iss': 'https://accounts.google.com',
        'aud': client_id,
        'sub': sub,
        'email': email,
        'email_verified': True,
        'iat': now,
        'exp': now + exp_offset,
        'nonce': nonce,
    }
    token = jwt.encode(payload, private_key, algorithm='RS256')
    return AuthCredentials(id_token=token, email=email, google_sub=sub, nonce=nonce)


async def _start_wire_tap(target_host, target_port):
    """Proxy TCP transparente que captura bytes brutos no fio para provar ocultação de metadados pelo TLS 1.3."""
    sniffed = bytearray()
    active_writers = set()

    async def pipe(src, dst):
        try:
            while chunk := await src.read(4096):
                sniffed.extend(chunk)
                dst.write(chunk)
                await dst.drain()
        except (ConnectionError, OSError):
            pass
        finally:
            dst.close()

    async def handle_tap(cli_reader, cli_writer):
        srv_reader, srv_writer = await asyncio.open_connection(target_host, target_port)
        active_writers.update((cli_writer, srv_writer))
        try:
            await asyncio.gather(pipe(cli_reader, srv_writer), pipe(srv_reader, cli_writer))
        finally:
            for writer in (cli_writer, srv_writer):
                active_writers.discard(writer)
                writer.transport.abort()

    tap = await asyncio.start_server(handle_tap, '127.0.0.1', 0)

    async def close_tap():
        tap.close()
        for writer in list(active_writers):
            writer.transport.abort()
        await tap.wait_closed()

    return close_tap, tap.sockets[0].getsockname()[1], sniffed


async def demo_tp4():
    """Exercita as 2 camadas do TP4 (TLS 1.3 + OIDC) offline em 4 passos."""
    client_id_oidc = 'demo-tp4.apps.googleusercontent.com'
    # Par RSA em memória usado para assinar/validar ID Tokens RS256 sem acessar o Google.
    jwt_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    with tempfile.TemporaryDirectory() as tmp:
        # Preparação: gera CA/certificado TLS temporários e sobe o relay exigindo TLS 1.3 + OIDC + políticas.
        ca_path, cert_path, key_path = _demo_tls_certs(Path(tmp))
        server = RelayServer(
            ServerIdentity.generate(),
            tls_context=build_server_tls_context(cert_path, key_path),
            token_validator=GoogleTokenValidator(client_id_oidc, jwks_client=_DemoJWKSClient(jwt_priv.public_key())),
            auth_policy=AuthorizationPolicy(
                allowed_domains=frozenset({'exemplo.com'}),
                blocked_emails=frozenset({'bloqueado@exemplo.com'}),
                max_connections_per_user=1,
            ),
        )
        srv_port = await server.start(host='127.0.0.1', port=0)
        # Proxy transparente para capturar os bytes brutos da rede (wire-tap) na conexão da Alice.
        close_tap, tap_port, sniffed = await _start_wire_tap('127.0.0.1', srv_port)
        client_tls = build_client_tls_context(ca_file=ca_path)
        clients = []

        async def connect_oidc(email, sub, *, port=srv_port, exp_offset=600):
            client = SecureClient()
            clients.append(client)
            creds = _demo_id_token(jwt_priv, client_id_oidc, sub, email, exp_offset=exp_offset)
            await client.connect('localhost', port, server.identity.certificate,
                                 tls_context=client_tls, auth_credentials=creds)
            return client

        try:
            # Passo 1 — Fluxo completo (TLS 1.3 + OIDC + E2E): Alice conecta via wire-tap e conversa com Bob.
            alice = await connect_oidc('alice@exemplo.com', 'sub-alice', port=tap_port)
            bob = await connect_oidc('bob@exemplo.com', 'sub-bob')
            await asyncio.gather(alice.wait_for_peer(bob.client_id), bob.wait_for_peer(alice.client_id))
            assert alice.writer.get_extra_info('ssl_object').version() == 'TLSv1.3'
            secret_text = 'mensagem secreta sob TLS 1.3'
            frame = await alice.send_message(bob.client_id, secret_text)
            assert (await bob.receive_message()).text == secret_text
            # 0x17 0x03 0x03 é o cabeçalho de registro TLS Application Data (envelope usado pelo TLS 1.3).
            assert b'\x17\x03\x03' in sniffed
            # Prova que e-mail, UUID (metadados) e texto da mensagem não vazam em claro no tráfego capturado.
            assert b'alice@exemplo.com' not in sniffed
            assert alice.client_id not in sniffed
            assert secret_text.encode() not in sniffed
            _, _, _, _, ciphertext = parse_e2e(frame)
            tls_pos = sniffed.rfind(b'\x17\x03\x03')
            tls_sample = bytes(sniffed[tls_pos:tls_pos + 48]).hex()
            print(f'  Texto original: {secret_text}', flush=True)
            print(f'  Mensagem cifrada E2E (AES-GCM, hex): {ciphertext.hex()}', flush=True)
            print(f'  Tráfego capturado no fio (TLS 1.3, amostra hex): {tls_sample}...', flush=True)
            print('PASSOU TP4 TLS+OIDC+E2E: TLS 1.3 ativo, OIDC validado e metadados ocultos no fio.', flush=True)

            # Passo 2 — Sem TLS: envia texto claro direto na porta TCP e confirma rejeição imediata.
            r_raw, w_raw = await asyncio.open_connection('127.0.0.1', srv_port)
            try:
                w_raw.write(b'GET / HTTP/1.1\r\n\r\n')
                await w_raw.drain()
                data = await asyncio.wait_for(r_raw.read(), 5)
                # O servidor encerra a conexão ou responde com um TLS Alert (0x15 0x03 ...).
                assert data == b'' or b'\x15\x03' in data
            finally:
                w_raw.close()
                await w_raw.wait_closed()
            print('PASSOU TP4 SEM TLS: conexão em texto claro rejeitada pelo servidor.', flush=True)

            # Passo 3 — Sem AUTH: negocia TLS 1.3 válido, mas tenta pular Kind.AUTH e enviar REGISTER direto.
            r_noauth, w_noauth = await asyncio.open_connection(
                '127.0.0.1', srv_port, ssl=client_tls, server_hostname='localhost'
            )
            try:
                pub = public_bytes(X25519PrivateKey.generate())
                await write_frame(w_noauth, pack(Kind.REGISTER, REGISTER.pack(uuid.uuid4().bytes, pub)), asyncio.Lock())
                try:
                    await asyncio.wait_for(read_frame(r_noauth), 5)
                except asyncio.IncompleteReadError:
                    # Servidor encerrou a conexão ao receber REGISTER antes de autenticar via OIDC.
                    pass
                else:
                    raise AssertionError('REGISTER sem AUTH foi aceito')
            finally:
                w_noauth.close()
                await w_noauth.wait_closed()
            print('PASSOU TP4 SEM AUTH: REGISTER sem ID Token recusado no túnel TLS.', flush=True)

            # Passo 4 — Políticas OIDC: testa 4 recusas obrigatórias (expiração, bloqueio, domínio e limite).
            for args in [
                ('expirado@exemplo.com', 'sub-exp', -120),   # ID Token expirado há 120s
                ('bloqueado@exemplo.com', 'sub-ban', 600),   # E-mail na lista blocked_emails
                ('externo@outro.com', 'sub-ext', 600),       # Domínio fora de allowed_domains
                ('alice@exemplo.com', 'sub-alice', 600),     # 2ª sessão da Alice (excede max_connections_per_user=1)
            ]:
                email, sub, exp_off = args
                try:
                    await connect_oidc(email, sub, exp_offset=exp_off)
                except (asyncio.IncompleteReadError, ProtocolError, ConnectionError):
                    pass
                else:
                    raise AssertionError(f'conexão indevida aceita para {email}')
            print('PASSOU TP4 POLÍTICAS OIDC: token expirado, bloqueio, domínio e limite recusados.', flush=True)
        finally:
            await asyncio.gather(*(c.close() for c in clients))
            await server.close()
            await close_tap()


async def demo(scenario='todos'):
    if scenario == 'tp4':
        await demo_tp4()
        print('DEMONSTRAÇÃO CONCLUÍDA: nenhuma chave, nonce, salt ou frame foi impresso.', flush=True)
        return

    server = RelayServer(ServerIdentity.generate())
    port = await server.start(port=0)
    clients = []

    async def connect(cid=None):
        client = SecureClient(cid)
        clients.append(client)
        await client.connect('127.0.0.1', port, server.identity.certificate)
        return client

    def enabled(name):
        return scenario in ('todos', name)

    try:
        a, b, c = await connect(), await connect(), await connect()
        for own, peer in [(a, b), (b, a), (c, a), (a, c), (b, c), (c, b)]:
            await own.wait_for_peer(peer.client_id)
        print('AMBIENTE: relay TCP local e três clientes registrados.', flush=True)

        if enabled('e2e'):
            frame = await a.send_message(b.client_id, 'mensagem fictícia A para B')
            assert (await b.receive_message()).text == 'mensagem fictícia A para B'
            await b.send_message(a.client_id, 'resposta fictícia B para A')
            assert (await a.receive_message()).text == 'resposta fictícia B para A'
            assert c.messages.empty()
            nonce, sender, recipient, seq, ciphertext = parse_e2e(frame)
            try:
                AESGCM(c.peers[a.client_id].key_recv).decrypt(nonce, ciphertext, aad(sender, recipient, seq))
            except InvalidTag:
                pass
            else:
                raise AssertionError('terceiro cliente conseguiu decifrar')
            print('PASSOU E2E: troca nos dois sentidos; C não recebeu nem conseguiu decifrar.', flush=True)

        if enabled('adulteracao'):
            frame = a.peers[b.client_id].encrypt_message(b'original')
            altered = frame[:-1] + bytes([frame[-1] ^ 1])
            before = b.peers[a.client_id].seq_recv
            await a.send_payload(altered)
            assert await next_event(b, 'rejected') == 'tag GCM inválida'
            assert b.messages.empty() and b.peers[a.client_id].seq_recv == before
            await a.send_payload(frame)
            assert (await b.receive_message()).text == 'original'
            print('PASSOU ADULTERAÇÃO: bitflip rejeitado por GCM; frame íntegro seguinte aceito.', flush=True)

        if enabled('replay'):
            frame = await a.send_message(b.client_id, 'uma única aceitação')
            await b.receive_message()
            await a.send_payload(frame)
            assert 'replay' in await next_event(b, 'rejected')
            assert b.messages.empty()
            print('PASSOU REPLAY: reenvio do mesmo frame rejeitado pelo contador.', flush=True)

        if enabled('framing'):
            reader, writer = await asyncio.open_connection('127.0.0.1', port)
            try:
                writer.write(struct.pack('!I', 0xffffffff))
                await writer.drain()
                assert await asyncio.wait_for(reader.read(), 5) == b''
            finally:
                writer.close()
                await writer.wait_closed()
            await a.send_message(b.client_id, 'relay permanece operacional')
            await b.receive_message()
            assert len(server.sessions) == 3
            print('PASSOU FRAMING: comprimento inválido encerrou só a conexão ofensora.', flush=True)

        if enabled('reconexao'):
            old = await a.send_message(b.client_id, 'sessão anterior')
            await b.receive_message()
            old_key = b.peers[a.client_id].key_recv
            old_id = a.client_id
            await a.close()
            await next_event(b, 'left')
            a = await connect(old_id)
            await asyncio.gather(a.wait_for_peer(b.client_id), b.wait_for_peer(a.client_id))
            assert b.peers[a.client_id].key_recv != old_key
            await a.send_payload(old)
            assert 'tag' in await next_event(b, 'rejected')
            await a.send_message(b.client_id, 'sessão renovada')
            await b.receive_message()
            print('PASSOU RECONEXÃO: mesmo UUID, novas chaves; frame antigo rejeitado.', flush=True)

        if enabled('pinning'):
            wrong = SecureClient()
            clients.append(wrong)
            try:
                await wrong.connect('127.0.0.1', port, ServerIdentity.generate().certificate)
            except ProtocolError as exc:
                assert 'pin' in str(exc)
            else:
                raise AssertionError('certificado inesperado foi aceito')
            print('PASSOU PINNING: certificado diferente do pin foi recusado.', flush=True)

        if scenario == 'todos':
            await demo_tp4()

        print('DEMONSTRAÇÃO CONCLUÍDA: nenhuma chave, nonce, salt ou frame foi impresso.', flush=True)
    finally:
        await asyncio.gather(*(client.close() for client in clients))
        await server.close()


def main():
    parser = argparse.ArgumentParser(description='Demonstrações reproduzíveis com três clientes TCP reais.')
    parser.add_argument(
        '--cenario',
        choices=['todos', 'e2e', 'adulteracao', 'replay', 'framing', 'reconexao', 'pinning', 'tp4'],
        default='todos',
    )
    args = parser.parse_args()
    try:
        asyncio.run(demo(args.cenario))
    except KeyboardInterrupt:
        pass


if __name__ == '__main__':
    main()
