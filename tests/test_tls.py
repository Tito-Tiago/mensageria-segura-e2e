"""Testes da camada TLS 1.3 (validação de CA, hostname e versão mínima)."""
import asyncio
import datetime as dt
import ssl

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from src.common.tls import build_client_tls_context, build_server_tls_context


def generate_ca_and_server_certs(tmp_path, hostname='localhost'):
    """Gera uma CA local de teste e um certificado de servidor assinado por ela."""
    now = dt.datetime.now(dt.timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Test CA TP4')])
    ca_ski = x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key())
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=7))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(ca_ski, critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    srv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    srv_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(srv_name)
        .issuer_name(ca_name)
        .public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=7))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(srv_key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski), critical=False)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(hostname)]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    ca_path = tmp_path / 'ca.pem'
    cert_path = tmp_path / 'fullchain.pem'
    key_path = tmp_path / 'privkey.pem'
    ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    cert_path.write_bytes(
        srv_cert.public_bytes(serialization.Encoding.PEM)
        + ca_cert.public_bytes(serialization.Encoding.PEM)
    )
    key_path.write_bytes(
        srv_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return ca_path, cert_path, key_path


async def _echo_handler(reader, writer):
    writer.close()
    await writer.wait_closed()


async def test_tls13_valido_com_verificacao_de_hostname(tmp_path):
    ca_path, cert_path, key_path = generate_ca_and_server_certs(tmp_path, hostname='localhost')
    srv_ctx = build_server_tls_context(cert_path, key_path)
    cli_ctx = build_client_tls_context(ca_file=ca_path)

    server = await asyncio.start_server(_echo_handler, '127.0.0.1', 0, ssl=srv_ctx)
    port = server.sockets[0].getsockname()[1]
    try:
        _, writer = await asyncio.open_connection('127.0.0.1', port, ssl=cli_ctx, server_hostname='localhost')
        ssl_obj = writer.get_extra_info('ssl_object')
        assert ssl_obj.version() == 'TLSv1.3'
        writer.close()
        await writer.wait_closed()
    finally:
        server.close()
        await server.wait_closed()


async def test_tls_rejeita_hostname_incorreto(tmp_path):
    ca_path, cert_path, key_path = generate_ca_and_server_certs(tmp_path, hostname='chat.exemplo.com')
    srv_ctx = build_server_tls_context(cert_path, key_path)
    cli_ctx = build_client_tls_context(ca_file=ca_path)

    server = await asyncio.start_server(_echo_handler, '127.0.0.1', 0, ssl=srv_ctx)
    port = server.sockets[0].getsockname()[1]
    try:
        with pytest.raises(ssl.SSLCertVerificationError):
            await asyncio.open_connection('127.0.0.1', port, ssl=cli_ctx, server_hostname='outro.exemplo.com')
    finally:
        server.close()
        await server.wait_closed()


async def test_tls_rejeita_tls12(tmp_path):
    ca_path, cert_path, key_path = generate_ca_and_server_certs(tmp_path, hostname='localhost')
    srv_ctx = build_server_tls_context(cert_path, key_path)
    tls12_client = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(ca_path))
    tls12_client.minimum_version = ssl.TLSVersion.TLSv1_2
    tls12_client.maximum_version = ssl.TLSVersion.TLSv1_2

    server = await asyncio.start_server(_echo_handler, '127.0.0.1', 0, ssl=srv_ctx)
    port = server.sockets[0].getsockname()[1]
    try:
        with pytest.raises((ssl.SSLError, ConnectionResetError)):
            await asyncio.open_connection('127.0.0.1', port, ssl=tls12_client, server_hostname='localhost')
    finally:
        server.close()
        await server.wait_closed()
