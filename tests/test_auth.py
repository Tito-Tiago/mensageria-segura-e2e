"""Testes unitários de OAuth 2.0 + PKCE (cliente) e validação OIDC/JWKS (servidor)."""
import base64
import hashlib
import threading
import time
import urllib.parse
import urllib.request
from types import SimpleNamespace

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from src.client.auth import GoogleOAuthClient, GoogleOAuthConfig, LocalCallbackServer, PKCEChallenge
from src.common.framing import ProtocolError
from src.server.auth import AuthenticatedUser, AuthorizationPolicy, GoogleTokenValidator


class FakeJWKSClient:
    """Substitui o endpoint JWKS do Google nos testes unitários sem acesso à rede."""

    def __init__(self, public_key):
        self._key = SimpleNamespace(key=public_key)

    def get_signing_key_from_jwt(self, token):
        return self._key


def make_rsa_pair():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private_key, private_key.public_key()


def sign_google_id_token(private_key, *, client_id='app-tp4.apps.googleusercontent.com',
                         sub='google-user-123', email='alice@exemplo.com',
                         email_verified=True, iss='https://accounts.google.com',
                         iat=None, exp=None, nonce=None):
    now = int(time.time())
    payload = {
        'iss': iss,
        'aud': client_id,
        'sub': sub,
        'email': email,
        'email_verified': email_verified,
        'name': 'Alice',
        'iat': now if iat is None else iat,
        'exp': now + 600 if exp is None else exp,
    }
    if nonce is not None:
        payload['nonce'] = nonce
    return jwt.encode(payload, private_key, algorithm='RS256')


def test_pkce_challenge_s256():
    pkce = PKCEChallenge.generate()
    expected = base64.urlsafe_b64encode(hashlib.sha256(pkce.verifier.encode('ascii')).digest()).rstrip(b'=').decode()
    assert pkce.challenge == expected
    assert len(pkce.state) >= 16
    assert len(pkce.nonce) >= 16


def test_url_autorizacao_google_contem_escopos_e_pkce():
    config = GoogleOAuthConfig(client_id='meu-client-id', redirect_port=8765)
    client = GoogleOAuthClient(config)
    pkce = PKCEChallenge.generate()
    url = client.build_authorization_url(pkce)
    parsed = urllib.parse.urlparse(url)
    params = urllib.parse.parse_qs(parsed.query)
    assert parsed.netloc == 'accounts.google.com'
    assert params['client_id'] == ['meu-client-id']
    assert params['scope'] == ['openid email profile']
    assert params['code_challenge_method'] == ['S256']
    assert params['code_challenge'] == [pkce.challenge]
    assert params['state'] == [pkce.state]
    assert params['nonce'] == [pkce.nonce]


def test_callback_local_e_troca_de_codigo_com_pkce():
    private_key, _ = make_rsa_pair()
    pkce = PKCEChallenge.generate()
    id_token = sign_google_id_token(private_key, nonce=pkce.nonce)

    callback = LocalCallbackServer('127.0.0.1', 0, '/callback', pkce.state)
    url = f'http://127.0.0.1:{callback.bound_port}/callback?code=auth-code-xyz&state={pkce.state}'

    def trigger_browser():
        with urllib.request.urlopen(url, timeout=5) as resp:
            assert resp.status == 200

    thread = threading.Thread(target=trigger_browser)
    thread.start()
    code = callback.wait_for_code(timeout=5)
    thread.join()
    assert code == 'auth-code-xyz'

    def fake_token_requester(endpoint, form):
        assert form['code'] == 'auth-code-xyz'
        assert form['code_verifier'] == pkce.verifier
        return {'id_token': id_token}

    oauth = GoogleOAuthClient(GoogleOAuthConfig(client_id='app-tp4.apps.googleusercontent.com'),
                              token_requester=fake_token_requester)
    creds = oauth.exchange_code(code, pkce)
    assert creds.id_token == id_token
    assert creds.email == 'alice@exemplo.com'
    assert creds.google_sub == 'google-user-123'
    assert creds.nonce == pkce.nonce


def test_validador_aceita_id_token_google_valido():
    priv, pub = make_rsa_pair()
    validator = GoogleTokenValidator('app-tp4.apps.googleusercontent.com', jwks_client=FakeJWKSClient(pub))
    token = sign_google_id_token(priv, nonce='nonce-123')
    user = validator.validate(token, expected_nonce='nonce-123')
    assert user == AuthenticatedUser(google_sub='google-user-123', email='alice@exemplo.com', name='Alice')


def test_validador_rejeita_claims_invalidos():
    priv, pub = make_rsa_pair()
    other_priv, _ = make_rsa_pair()
    validator = GoogleTokenValidator('app-tp4.apps.googleusercontent.com', jwks_client=FakeJWKSClient(pub))
    now = int(time.time())

    # Expirado
    with pytest.raises(ProtocolError, match='expirado'):
        validator.validate(sign_google_id_token(priv, exp=now - 60))

    # iat antigo demais
    with pytest.raises(ProtocolError, match='iat'):
        validator.validate(sign_google_id_token(priv, iat=now - 7200))

    # Audiência errada
    with pytest.raises(ProtocolError, match='aud'):
        validator.validate(sign_google_id_token(priv, client_id='outra-app'))

    # Emissor errado
    with pytest.raises(ProtocolError, match='iss'):
        validator.validate(sign_google_id_token(priv, iss='https://malicioso.exemplo.com'))

    # E-mail não verificado
    with pytest.raises(ProtocolError, match='verificado'):
        validator.validate(sign_google_id_token(priv, email_verified=False))

    # Nonce incorreto
    with pytest.raises(ProtocolError, match='nonce'):
        validator.validate(sign_google_id_token(priv, nonce='certo'), expected_nonce='errado')

    # Assinatura de outra chave
    with pytest.raises(ProtocolError, match='inválido'):
        validator.validate(sign_google_id_token(other_priv))


def test_politica_de_autorizacao():
    policy = AuthorizationPolicy(
        allowed_domains=frozenset({'ufmg.br'}),
        blocked_emails=frozenset({'banido@ufmg.br'}),
        max_connections_per_user=2,
    )
    ok_user = AuthenticatedUser(google_sub='1', email='aluno@ufmg.br')
    policy.check_user(ok_user)
    policy.check_connection_limit(1)

    with pytest.raises(ProtocolError, match='bloqueado'):
        policy.check_user(AuthenticatedUser(google_sub='2', email='banido@ufmg.br'))

    with pytest.raises(ProtocolError, match='domínio'):
        policy.check_user(AuthenticatedUser(google_sub='3', email='externo@gmail.com'))

    with pytest.raises(ProtocolError, match='limite'):
        policy.check_connection_limit(2)
