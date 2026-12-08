"""Autenticação OAuth 2.0 / OIDC com Google Identity (Authorization Code + PKCE)."""
import base64
import hashlib
import json
import os
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, HTTPServer

import jwt

from src.common.framing import ProtocolError

GOOGLE_AUTH_ENDPOINT = 'https://accounts.google.com/o/oauth2/v2/auth'
GOOGLE_TOKEN_ENDPOINT = 'https://oauth2.googleapis.com/token'
DEFAULT_SCOPES = 'openid email profile'


@dataclass(frozen=True)
class GoogleOAuthConfig:
    """Parâmetros públicos da aplicação OAuth 2.0 registrada no Google Cloud."""
    client_id: str
    client_secret: str = ''
    redirect_host: str = '127.0.0.1'
    redirect_port: int = 8765
    redirect_path: str = '/callback'
    scopes: str = DEFAULT_SCOPES
    auth_endpoint: str = GOOGLE_AUTH_ENDPOINT
    token_endpoint: str = GOOGLE_TOKEN_ENDPOINT

    @property
    def redirect_uri(self):
        return f'http://{self.redirect_host}:{self.redirect_port}{self.redirect_path}'

    @classmethod
    def from_env(cls, *, client_id=None, client_secret=None, redirect_port=None):
        resolved_id = (client_id or os.environ.get('GOOGLE_CLIENT_ID', '')).strip()
        if not resolved_id:
            raise ProtocolError('GOOGLE_CLIENT_ID não configurado')
        resolved_secret = (client_secret if client_secret is not None
                           else os.environ.get('GOOGLE_CLIENT_SECRET', '')).strip()
        port = int(redirect_port or os.environ.get('OAUTH_CALLBACK_PORT') or '8765')
        return cls(client_id=resolved_id, client_secret=resolved_secret, redirect_port=port)


@dataclass(frozen=True)
class AuthCredentials:
    """Credenciais OIDC mantidas em memória pelo cliente após o login Google."""
    id_token: str
    email: str
    google_sub: str
    nonce: str = ''

    def as_dict(self):
        return {
            'id_token': self.id_token,
            'email': self.email,
            'google_sub': self.google_sub,
        }


@dataclass(frozen=True)
class PKCEChallenge:
    """Parâmetros efêmeros de PKCE (S256), state (anti-CSRF) e nonce (OIDC)."""
    verifier: str
    challenge: str
    state: str
    nonce: str

    @classmethod
    def generate(cls):
        # PKCE S256: o verifier fica guardado no cliente; só o hash (challenge) vai na URL do navegador.
        verifier = secrets.token_urlsafe(64)
        digest = hashlib.sha256(verifier.encode('ascii')).digest()
        challenge = base64.urlsafe_b64encode(digest).rstrip(b'=').decode('ascii')
        return cls(
            verifier=verifier,
            challenge=challenge,
            # state protege o callback local contra CSRF; nonce vincula o ID Token a esta tentativa de login.
            state=secrets.token_urlsafe(24),
            nonce=secrets.token_urlsafe(24),
        )


class LocalCallbackServer:
    """Servidor HTTP temporário em loopback para capturar o código OAuth."""

    def __init__(self, host, port, expected_path, expected_state):
        self.host = host
        self.port = port
        self.expected_path = expected_path
        self.expected_state = expected_state
        self.code = None
        self.error = None
        self._server = self._create_server()

    def _create_server(self):
        parent = self

        class CallbackHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                parsed = urllib.parse.urlparse(self.path)
                if parsed.path != parent.expected_path:
                    self.send_response(404)
                    self.end_headers()
                    return
                params = urllib.parse.parse_qs(parsed.query)
                if 'error' in params:
                    parent.error = params['error'][0]
                    self._respond(400, 'Autenticação cancelada ou negada pelo Google.')
                    return
                received_state = params.get('state', [''])[0]
                code = params.get('code', [''])[0]
                # Comparação em tempo constante garante que o redirecionamento corresponde ao login iniciado aqui.
                if not secrets.compare_digest(received_state, parent.expected_state):
                    parent.error = 'state inválido'
                    self._respond(400, 'Parâmetro state inválido.')
                    return
                if not code:
                    parent.error = 'código ausente'
                    self._respond(400, 'Código de autorização ausente.')
                    return
                parent.code = code
                self._respond(200, 'Login concluído com sucesso! Você pode voltar ao terminal.')

            def _respond(self, status, message):
                body = f'<html><body><h2>{message}</h2></body></html>'.encode('utf-8')
                self.send_response(status)
                self.send_header('Content-Type', 'text/html; charset=utf-8')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format, *args):
                # Evita poluir o terminal da CLI com logs HTTP.
                pass

        class ReusableHTTPServer(HTTPServer):
            allow_reuse_address = True

        # Timeout curto no socket permite checar o deadline periodicamente enquanto espera o usuário no navegador.
        server = ReusableHTTPServer((self.host, self.port), CallbackHandler)
        server.timeout = 0.5
        return server

    @property
    def bound_port(self):
        return self._server.server_address[1]

    def wait_for_code(self, timeout=180):
        deadline = time.monotonic() + timeout
        try:
            while self.code is None and self.error is None:
                if time.monotonic() >= deadline:
                    raise ProtocolError('tempo esgotado aguardando login no navegador')
                self._server.handle_request()
            if self.error is not None:
                raise ProtocolError(f'falha no login Google: {self.error}')
            return self.code
        finally:
            self._server.server_close()


class GoogleOAuthClient:
    """Orquestra o fluxo Authorization Code + PKCE com o Google Identity."""

    def __init__(self, config, *, token_requester=None):
        self.config = config
        self._token_requester = token_requester or self._post_form

    def build_authorization_url(self, pkce, *, redirect_uri=None):
        # Etapa 1 do Authorization Code + PKCE: envia apenas o hash (code_challenge), nunca o verifier.
        params = {
            'client_id': self.config.client_id,
            'redirect_uri': redirect_uri or self.config.redirect_uri,
            'response_type': 'code',
            'scope': self.config.scopes,
            'code_challenge': pkce.challenge,
            'code_challenge_method': 'S256',
            'state': pkce.state,
            'nonce': pkce.nonce,
            'prompt': 'select_account',  # Força a tela de escolha de conta do Google.
        }
        return f'{self.config.auth_endpoint}?{urllib.parse.urlencode(params)}'

    def exchange_code(self, code, pkce, *, redirect_uri=None):
        # Etapa 2 (back-channel): troca o code pelo ID Token provando posse do code_verifier original.
        form = {
            'grant_type': 'authorization_code',
            'code': code,
            'client_id': self.config.client_id,
            'redirect_uri': redirect_uri or self.config.redirect_uri,
            'code_verifier': pkce.verifier,
        }
        if self.config.client_secret:
            # Apps tipo Desktop no Google Cloud ainda exigem client_secret mesmo com PKCE.
            form['client_secret'] = self.config.client_secret

        data = self._token_requester(self.config.token_endpoint, form)
        id_token = data.get('id_token')
        if not isinstance(id_token, str) or not id_token:
            raise ProtocolError('resposta OAuth sem id_token')

        # Leitura apenas informativa no cliente; a validação criptográfica ocorre no servidor.
        try:
            claims = jwt.decode(id_token, options={'verify_signature': False})
        except jwt.PyJWTError as exc:
            raise ProtocolError('id_token recebido do Google é inválido') from exc

        if claims.get('nonce') != pkce.nonce:
            raise ProtocolError('nonce do id_token não corresponde à solicitação')

        return AuthCredentials(
            id_token=id_token,
            email=str(claims.get('email', '')),
            google_sub=str(claims.get('sub', '')),
            nonce=pkce.nonce,
        )

    def authenticate(self, *, open_browser=True, timeout=180, notify=print):
        # Fluxo completo: 1) gera PKCE/state/nonce -> 2) sobe callback em loopback ->
        # 3) abre login Google no navegador -> 4) recebe o code e troca pelo ID Token.
        pkce = PKCEChallenge.generate()
        callback = LocalCallbackServer(
            self.config.redirect_host,
            self.config.redirect_port,
            self.config.redirect_path,
            pkce.state,
        )
        redirect_uri = f'http://{self.config.redirect_host}:{callback.bound_port}{self.config.redirect_path}'
        auth_url = self.build_authorization_url(pkce, redirect_uri=redirect_uri)
        notify('Abrindo navegador para login com o Google...')
        notify(f'Se o navegador não abrir automaticamente, acesse:\n{auth_url}')
        if open_browser:
            webbrowser.open(auth_url)
        code = callback.wait_for_code(timeout=timeout)
        return self.exchange_code(code, pkce, redirect_uri=redirect_uri)

    @staticmethod
    def _post_form(url, form):
        encoded = urllib.parse.urlencode(form).encode('utf-8')
        request = urllib.request.Request(
            url,
            data=encoded,
            headers={'Content-Type': 'application/x-www-form-urlencoded'},
            method='POST',
        )
        try:
            with urllib.request.urlopen(request, timeout=15) as response:
                return json.loads(response.read().decode('utf-8'))
        except (urllib.error.URLError, json.JSONDecodeError, TimeoutError) as exc:
            raise ProtocolError('falha ao trocar código OAuth pelo token no Google') from exc
