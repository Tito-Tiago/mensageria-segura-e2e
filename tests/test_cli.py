import asyncio
import sys
import uuid
from types import SimpleNamespace

import pytest
import pytest_asyncio

from src.client.connection import SecureClient
from src.server.identity import ServerIdentity
from src.server.main import RelayServer


@pytest_asyncio.fixture
async def cli_system(tmp_path):
    server = RelayServer(ServerIdentity.generate())
    port = await server.start(port=0)
    cert = tmp_path / 'server.crt'
    cert.write_bytes(server.identity.certificate)
    processes = []

    async def launch():
        cid = uuid.uuid4()
        proc = await asyncio.create_subprocess_exec(
            sys.executable, '-m', 'src.client.main', '--host', '127.0.0.1', '--port', str(port),
            '--cert', str(cert), '--id', str(cid), '--legacy-no-tp4',
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        processes.append(proc)
        await asyncio.wait_for(proc.stdout.readuntil(b'Conectado.'), 5)
        return cid.bytes, proc

    yield server, port, launch
    for proc in processes:
        if proc.returncode is None:
            proc.terminate()
            await proc.wait()
    await server.close()


async def test_cli_envia_recebe_lista_e_sai(cli_system):
    server, port, launch = cli_system
    cid, proc = await launch()
    peer = SecureClient()
    try:
        await peer.connect('127.0.0.1', port, server.identity.certificate)
        await peer.wait_for_peer(cid)
        await asyncio.wait_for(proc.stdout.readuntil(b'entrou.'), 5)
        proc.stdin.write(f'/send {uuid.UUID(bytes=peer.client_id)} resposta do terminal\n'.encode())
        await proc.stdin.drain()
        assert (await peer.receive_message()).text == 'resposta do terminal'
        await peer.send_message(cid, 'recebida no terminal')
        await asyncio.wait_for(proc.stdout.readuntil(b'recebida no terminal'), 5)
        proc.stdin.write(b'/to 1\nmensagem ao selecionado\n/send\n/to 99\ncontinua no selecionado\n')
        await proc.stdin.drain()
        assert (await peer.receive_message()).text == 'mensagem ao selecionado'
        assert (await peer.receive_message()).text == 'continua no selecionado'
        proc.stdin.write(b'/help\n/peers\n/id\n/quit\n')
        await proc.stdin.drain()
        out, err = await asyncio.wait_for(proc.communicate(), 5)
        assert str(uuid.UUID(bytes=peer.client_id)).encode() in out
        assert b'Cliente encerrado.' in out and proc.returncode == 0 and not err
    finally:
        await peer.close()


async def test_cli_sai_ao_servidor_cair_sem_esperar_stdin(cli_system):
    server, _, launch = cli_system
    _, proc = await launch()
    await server.close()
    await asyncio.wait_for(proc.wait(), 5)
    assert proc.returncode == 0
    assert b'Cliente encerrado.' in await proc.stdout.read()


async def test_servidor_cli_ctrl_c_com_cliente_ativo(tmp_path):
    import signal
    identity = ServerIdentity.generate()
    key, cert = tmp_path / 'server.key', tmp_path / 'server.crt'
    identity.save(key, cert)
    proc = await asyncio.create_subprocess_exec(
        sys.executable, '-m', 'src.server.main', '--host', '127.0.0.1', '--port', '0',
        '--key', str(key), '--cert', str(cert), '--legacy-no-tp4',
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    peer = SecureClient()
    try:
        line = await asyncio.wait_for(proc.stdout.readline(), 5)
        port = int(line.decode().split(':')[1].split('.')[0])
        await peer.connect('127.0.0.1', port, identity.certificate)
        proc.send_signal(signal.SIGINT)
        await asyncio.wait_for(proc.wait(), 5)
        await asyncio.wait_for(peer.closed.wait(), 5)
        assert proc.returncode == 0
        assert b'Traceback' not in await proc.stderr.read()
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
        await peer.close()


async def test_cli_valida_cert_antes_do_oauth(tmp_path, monkeypatch):
    from src.client import main as client_main
    chamado = False

    class FakeOAuth:
        def __init__(self, *args, **kwargs):
            nonlocal chamado
            chamado = True

    monkeypatch.setattr(client_main, 'GoogleOAuthClient', FakeOAuth)
    args = SimpleNamespace(
        id=None,
        cert=str(tmp_path / 'inexistente.crt'),
        legacy_no_tp4=False,
        ca_file=None,
        google_client_id='cid',
        google_client_secret='',
        callback_port=8765,
        host='127.0.0.1',
        port=8888,
    )
    with pytest.raises(FileNotFoundError):
        await client_main.run(args)
    assert not chamado
