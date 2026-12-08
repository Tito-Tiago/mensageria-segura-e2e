"""Interface de terminal. A conversa exibida aqui não é um log de aplicação."""
import argparse
import asyncio
import os
import ssl
import sys
import uuid
from pathlib import Path

from src.client.auth import GoogleOAuthClient, GoogleOAuthConfig
from src.client.connection import SecureClient
from src.common.env import load_env_file
from src.common.framing import ProtocolError
from src.common.tls import build_client_tls_context
from src.server.identity import validate_certificate

HELP = ('/peers: listar | /to NUMERO_OU_UUID: escolher | /send NUMERO_OU_UUID TEXTO\n'
        '/id: seu UUID | /help: ajuda | /quit: sair\n'
        'Após /to, digite o texto diretamente para enviar.')


def select_peer(client, value):
    # A lista ordenada deve ser a mesma exibida pelo comando /peers.
    peers = sorted(client.peers)
    try:
        if value.isdecimal():
            # A interface começa em 1; os índices da lista começam em 0.
            index = int(value) - 1
            if not 0 <= index < len(peers):
                raise ValueError
            return peers[index]
        raw = uuid.UUID(value).bytes
        if raw in client.peers:
            return raw
    except (ValueError, IndexError):
        pass
    raise ProtocolError('destinatário inválido; consulte /peers')


async def display_messages(client):
    # Esta tarefa exibe mensagens mesmo enquanto o usuário digita.
    while True:
        message = await client.messages.get()
        print(f'\n[{uuid.UUID(bytes=message.sender_id)}] {message.text}', flush=True)


async def display_events(client):
    while True:
        kind, value = await client.events.get()
        if kind in ('joined', 'left'):
            action = 'entrou' if kind == 'joined' else 'saiu'
            print(f'\nPeer {uuid.UUID(bytes=value)} {action}. Use /peers.', flush=True)
        else:
            print(f'\nAviso: {value}', flush=True)


async def read_terminal_line(stdin, disconnected):
    """Espera uma linha ou a queda do servidor, sem deixar leitura pendente."""
    line_task = asyncio.create_task(stdin.readline())
    try:
        # Sai assim que houver entrada ou a conexão for encerrada.
        done, _ = await asyncio.wait(
            [line_task, disconnected], return_when=asyncio.FIRST_COMPLETED)
        if disconnected in done:
            return None
        raw = line_task.result()
        return raw.decode('utf-8').rstrip('\r\n') if raw else None
    finally:
        if not line_task.done():
            line_task.cancel()
            await asyncio.gather(line_task, return_exceptions=True)


async def execute_command(client, line, selected):
    """Executa uma linha e devolve o destinatário selecionado para a próxima."""
    if line == '/help':
        print(HELP)
    elif line == '/id':
        own_uuid = uuid.UUID(bytes=client.client_id)
        if client.auth and client.auth.get('email'):
            print(f'{own_uuid} ({client.auth["email"]})')
        else:
            print(own_uuid)
    elif line == '/peers':
        if not client.peers:
            print('Nenhum outro cliente conectado.')
        for index, peer in enumerate(sorted(client.peers), 1):
            print(f'{index}: {uuid.UUID(bytes=peer)}')
    elif line.startswith('/to '):
        # Guarda o destinatário para as próximas linhas de texto.
        selected = select_peer(client, line[4:].strip())
        print(f'Destinatário: {uuid.UUID(bytes=selected)}')
    elif line.startswith('/send '):
        # Divide em até três partes para preservar os espaços da mensagem.
        parts = line.split(' ', 2)
        if len(parts) != 3:
            raise ProtocolError('use /send NUMERO_OU_UUID TEXTO')
        target = select_peer(client, parts[1])
        await client.send_message(target, parts[2])
        print('Mensagem enviada.')
    elif line.startswith('/'):
        raise ProtocolError('comando desconhecido; use /help')
    elif line:
        if selected is None:
            raise ProtocolError('escolha destinatário com /to ou use /send')
        await client.send_message(selected, line)
        print('Mensagem enviada.')
    return selected


async def run(args):
    client_id = uuid.UUID(args.id).bytes if args.id else None
    client = SecureClient(client_id)
    transport = None
    tasks = []
    try:
        # Falha rápido se o certificado pinado (TP3) estiver ausente/inválido, antes de abrir o navegador pro Google.
        pinned_certificate = Path(args.cert).read_bytes()
        validate_certificate(pinned_certificate)
        tls_context = None
        credentials = None
        if not args.legacy_no_tp4:
            tls_context = build_client_tls_context(args.ca_file)
            oauth_config = GoogleOAuthConfig.from_env(
                client_id=args.google_client_id,
                client_secret=args.google_client_secret,
                redirect_port=args.callback_port,
            )
            oauth_client = GoogleOAuthClient(oauth_config)
            # Roda em thread porque o servidor HTTP local de callback e o POST ao Google são síncronos/bloqueantes.
            credentials = await asyncio.to_thread(oauth_client.authenticate)

        await client.connect(
            args.host,
            args.port,
            pinned_certificate,
            tls_context=tls_context,
            auth_credentials=credentials,
        )
        identity_msg = (f'Conectado como {client.auth["email"]}. '
                        if client.auth and client.auth.get('email') else 'Conectado. ')
        print(f'{identity_msg}Seu UUID: {uuid.UUID(bytes=client.client_id)}\n{HELP}', flush=True)
        # Entrada assíncrona real no Linux/macOS: desconectar não deixa thread input presa.
        stdin = asyncio.StreamReader()
        transport, _ = await asyncio.get_running_loop().connect_read_pipe(
            lambda: asyncio.StreamReaderProtocol(stdin), sys.stdin)
        disconnected = asyncio.create_task(client.closed.wait())
        # Interface, avisos e detecção de desconexão rodam em paralelo.
        tasks = [asyncio.create_task(display_messages(client)),
                 asyncio.create_task(display_events(client)), disconnected]
        selected = None
        while not client.closed.is_set():
            print('> ', end='', flush=True)
            line = await read_terminal_line(stdin, disconnected)
            if line is None or line == '/quit':
                break
            try:
                selected = await execute_command(client, line, selected)
            except (ProtocolError, ConnectionError, OSError, TimeoutError) as exc:
                reason = str(exc) if isinstance(exc, ProtocolError) else 'falha de conexão'
                print(f'Aviso: {reason}', flush=True)
    finally:
        # Encerra as tarefas de interface antes de fechar a conexão.
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        if transport:
            transport.close()
        await client.close()
        print('Cliente encerrado.', flush=True)


def main():
    load_env_file()
    parser = argparse.ArgumentParser(description='Cliente de mensageria E2E com TLS 1.3 e Google OIDC.')
    parser.add_argument('--host', default=os.environ.get('SERVER_HOST') or '127.0.0.1')
    parser.add_argument('--port', type=int, default=int(os.environ.get('SERVER_PORT') or '8888'))
    parser.add_argument('--cert', default=os.environ.get('SERVER_PINNED_CERT') or 'certs/server.crt',
                        help='Certificado RSA pinado do servidor (defesa em profundidade do TP3)')
    parser.add_argument('--ca-file', default=os.environ.get('TLS_CA_FILE') or None,
                        help='CA alternativa apenas para testes locais (omita para Let\'s Encrypt)')
    parser.add_argument('--google-client-id', default=os.environ.get('GOOGLE_CLIENT_ID') or None,
                        help='Client ID da aplicação OAuth 2.0 no Google Cloud')
    parser.add_argument('--google-client-secret', default=os.environ.get('GOOGLE_CLIENT_SECRET') or '',
                        help='Client Secret opcional (necessário em apps Desktop do Google Cloud)')
    parser.add_argument('--callback-port', type=int, default=int(os.environ.get('OAUTH_CALLBACK_PORT') or '8765'),
                        help='Porta local em 127.0.0.1 para receber o callback OAuth')
    parser.add_argument('--id', help='UUID v4 opcional para testar reconexão')
    parser.add_argument('--legacy-no-tp4', action='store_true',
                        help='Desativa TLS 1.3 e OIDC (apenas para testes legados do TP3)')
    args = parser.parse_args()
    try:
        asyncio.run(run(args))
    except KeyboardInterrupt:
        pass
    except ssl.SSLCertVerificationError:
        parser.exit(1, 'Falha TLS: certificado do servidor inválido ou hostname não confere.\n')
    except ssl.SSLError:
        parser.exit(1, 'Falha TLS: erro ao negociar conexão TLS 1.3 com o servidor.\n')
    except ProtocolError as exc:
        parser.exit(1, f'Falha de autenticação ou protocolo: {exc}\n')
    except (OSError, ValueError, asyncio.IncompleteReadError, TimeoutError):
        parser.exit(1, 'Falha ao conectar. Confira servidor, certificado pinado e UUID v4.\n')


if __name__ == '__main__':
    main()
