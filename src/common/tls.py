"""Configuração centralizada de TLS 1.3 para cliente e servidor."""
import ssl
from pathlib import Path


class TLSConfigError(ValueError):
    """Erro de configuração dos certificados ou parâmetros TLS."""


def build_server_tls_context(cert_path, key_path):
    """Cria um SSLContext TLS 1.3 obrigatório para o servidor (ex.: Let's Encrypt)."""
    cert_file = Path(cert_path)
    key_file = Path(key_path)
    if not cert_file.is_file():
        raise TLSConfigError(f'Certificado TLS não encontrado: {cert_file}')
    if not key_file.is_file():
        raise TLSConfigError(f'Chave privada TLS não encontrada: {key_file}')

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    # Fixa mínimo e máximo em TLS 1.3 para impedir downgrade e garantir cifras AEAD modernas (ex.: TLS_AES_128_GCM_SHA256).
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    # Carrega a cadeia completa (ex.: fullchain.pem) e a chave privada (privkey.pem) do servidor.
    context.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
    return context


def build_client_tls_context(ca_file=None):
    """Cria um SSLContext TLS 1.3 para o cliente validando cadeia de CA e hostname.

    Em produção com Let's Encrypt, ca_file deve ser None para usar a cadeia de
    confiança padrão do sistema operacional. O parâmetro ca_file existe apenas
    para permitir testes automatizados com uma CA local temporária.
    """
    if ca_file is not None and not Path(ca_file).is_file():
        raise TLSConfigError(f'Arquivo de CA não encontrado: {ca_file}')

    # Carrega a cadeia de CAs confiáveis do sistema (ex.: Let's Encrypt) ou a CA local nos testes.
    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(ca_file) if ca_file else None)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    # Exige certificado válido da cadeia e confere se o hostname/SAN bate com o domínio conectado (evita MITM).
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = True
    return context
