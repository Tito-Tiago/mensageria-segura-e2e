"""Validação de ID Tokens do Google (OIDC/JWKS) e políticas de autorização."""
import os
import time
from dataclasses import dataclass

import jwt

from src.common.framing import ProtocolError

GOOGLE_JWKS_URL = 'https://www.googleapis.com/oauth2/v3/certs'
GOOGLE_ISSUERS = ('https://accounts.google.com', 'accounts.google.com')


@dataclass(frozen=True)
class AuthenticatedUser:
    """Identidade real verificada pelo servidor a partir do ID Token Google."""
    google_sub: str
    email: str
    name: str = ''


@dataclass(frozen=True)
class AuthorizationPolicy:
    """Regras de controle de acesso aplicadas após validar o ID Token."""
    allowed_domains: frozenset[str] = frozenset()
    blocked_emails: frozenset[str] = frozenset()
    max_connections_per_user: int = 3

    @classmethod
    def from_env(cls, *, allowed_domains=None, blocked_emails=None, max_connections_per_user=None):
        raw_domains = allowed_domains if allowed_domains is not None else os.environ.get('ALLOWED_DOMAINS', '')
        raw_blocked = blocked_emails if blocked_emails is not None else os.environ.get('BLOCKED_EMAILS', '')
        raw_limit = (max_connections_per_user if max_connections_per_user is not None
                     else int(os.environ.get('MAX_CONNECTIONS_PER_USER') or '3'))
        domains = frozenset(d.strip().lower() for d in raw_domains.split(',') if d.strip())
        blocked = frozenset(e.strip().lower() for e in raw_blocked.split(',') if e.strip())
        return cls(
            allowed_domains=domains,
            blocked_emails=blocked,
            max_connections_per_user=raw_limit,
        )

    def check_user(self, user):
        # Aplica lista de bloqueio e restrição de domínio após a identidade já ter sido provada pelo Google.
        email = user.email.lower()
        if email in self.blocked_emails:
            raise ProtocolError('usuário bloqueado pela política do servidor')
        if self.allowed_domains:
            _, _, domain = email.partition('@')
            if domain not in self.allowed_domains:
                raise ProtocolError('domínio de e-mail não autorizado')

    def check_connection_limit(self, active_connections):
        # Valor <= 0 desativa o limite de sessões simultâneas por conta Google (google_sub).
        if self.max_connections_per_user > 0 and active_connections >= self.max_connections_per_user:
            raise ProtocolError('limite de conexões simultâneas por usuário atingido')


class GoogleTokenValidator:
    """Valida assinatura (JWKS) e claims obrigatórios de ID Tokens do Google."""

    def __init__(self, client_id, *, jwks_url=GOOGLE_JWKS_URL, max_token_age=3600, leeway=30, jwks_client=None):
        if not client_id:
            raise ValueError('client_id do Google é obrigatório')
        self.client_id = client_id
        self.max_token_age = max_token_age
        self.leeway = leeway
        # PyJWKClient baixa e faz cache das chaves públicas RSA do Google usando o 'kid' do cabeçalho do JWT.
        self.jwks_client = jwks_client or jwt.PyJWKClient(jwks_url, cache_keys=True)

    def validate(self, id_token, expected_nonce=''):
        if not id_token or not isinstance(id_token, str):
            raise ProtocolError('ID Token ausente')

        try:
            # 1) Busca a chave pública do Google pelo 'kid' e verifica assinatura RS256, expiração (exp) e audiência (aud).
            signing_key = self.jwks_client.get_signing_key_from_jwt(id_token)
            claims = jwt.decode(
                id_token,
                signing_key.key,
                algorithms=['RS256'],
                audience=self.client_id,
                leeway=self.leeway,  # Tolerância para pequena diferença de relógio entre cliente/servidor/Google.
                options={'require': ['exp', 'iat', 'iss', 'aud', 'sub']},
            )
        except jwt.ExpiredSignatureError as exc:
            raise ProtocolError('ID Token expirado') from exc
        except jwt.InvalidAudienceError as exc:
            raise ProtocolError('audiência (aud) do ID Token inválida') from exc
        except (jwt.PyJWTError, OSError) as exc:
            raise ProtocolError('ID Token inválido') from exc

        # 2) Valida emissor (Google pode emitir com ou sem prefixo https://).
        issuer = claims.get('iss')
        if issuer not in GOOGLE_ISSUERS:
            raise ProtocolError('emissor (iss) do ID Token inválido')

        # 3) Garante que o token não foi emitido no futuro nem é antigo demais (além de max_token_age).
        now = time.time()
        iat = claims.get('iat')
        if not isinstance(iat, (int, float)):
            raise ProtocolError('claim iat inválido')
        if iat > now + self.leeway or (now - iat) > self.max_token_age:
            raise ProtocolError('ID Token antigo demais ou com iat inválido')

        # 4) Se o fluxo PKCE enviou nonce, exige correspondência exata no token assinado (anti-replay).
        if expected_nonce and claims.get('nonce') != expected_nonce:
            raise ProtocolError('nonce do ID Token inválido')

        # 5) Exige booleano estrito True para não confiar em e-mail não confirmado pelo Google.
        if claims.get('email_verified') is not True:
            raise ProtocolError('e-mail do usuário não verificado pelo Google')

        sub = claims.get('sub')
        email = claims.get('email')
        if not isinstance(sub, str) or not sub or not isinstance(email, str) or not email:
            raise ProtocolError('claims de identidade ausentes no ID Token')

        return AuthenticatedUser(
            google_sub=sub,
            email=email,
            name=str(claims.get('name', '')),
        )
