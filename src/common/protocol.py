"""Contrato binário compartilhado. Inteiros são sempre big-endian."""
import struct
import uuid
from enum import IntEnum

from src.common.framing import ProtocolError

VERSION = 1
MAX_PLAINTEXT = 4096
MAX_SEQ = (1 << 64) - 1
# Nonce, remetente, destinatário e contador; o ciphertext e a tag vêm depois.
E2E_HEADER = struct.Struct('!12s16s16sQ')
CONTROL_HEADER = struct.Struct('!16s32sQ')  # destino, contexto da conexão, seq
REGISTER = struct.Struct('!16s32s')
PEER_INFO = struct.Struct('!16s32s16s')  # UUID, X25519 raw, salt do par


class Kind(IntEnum):
    # O tipo indica como interpretar o conteúdo do envelope.
    REGISTER = 1
    WELCOME = 2
    PEER = 3
    LEFT = 4
    ERROR = 5
    E2E = 6
    # TP4: ordem na conexão = TLS 1.3 -> AUTH -> AUTH_OK -> REGISTER -> WELCOME -> PEER/E2E.
    AUTH = 7
    AUTH_OK = 8


def encode_auth(id_token, nonce=''):
    """Empacota o ID Token JWT e o nonce opcional para o frame AUTH."""
    # Usa encode_blob (prefixo de 2 bytes de tamanho) para delimitar JWT e nonce sem ambiguidade.
    return encode_blob(id_token.encode('utf-8')) + encode_blob(nonce.encode('utf-8'))


def decode_auth(payload):
    """Extrai (id_token, nonce) de um frame AUTH."""
    raw_token, pos = decode_blob(payload)
    raw_nonce, end = decode_blob(payload, pos)
    # Rejeita qualquer dado extra no final do frame para evitar ambiguidade de parsing.
    if end != len(payload):
        raise ProtocolError('autenticação com bytes extras')
    try:
        return raw_token.decode('utf-8'), raw_nonce.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise ProtocolError('token de autenticação malformado') from exc


def encode_auth_ok(email):
    """Empacota a confirmação de autenticação com o e-mail verificado."""
    return encode_blob(email.encode('utf-8'))


def decode_auth_ok(payload):
    """Extrai o e-mail confirmado pelo servidor no frame AUTH_OK."""
    raw_email, end = decode_blob(payload)
    if end != len(payload):
        raise ProtocolError('confirmação de autenticação inválida')
    try:
        return raw_email.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise ProtocolError('confirmação de autenticação malformada') from exc


def pack(kind, payload):
    return bytes((VERSION, kind)) + payload


def unpack(body):
    # Os dois primeiros bytes identificam versão e tipo da mensagem.
    if len(body) < 2 or body[0] != VERSION:
        raise ProtocolError('versão ou envelope inválido')
    try:
        return Kind(body[1]), body[2:]
    except ValueError as exc:
        raise ProtocolError('tipo desconhecido') from exc


def validate_id(raw):
    if len(raw) != 16:
        raise ProtocolError('UUID inválido')
    value = uuid.UUID(bytes=raw)
    if value.version != 4 or value.variant != uuid.RFC_4122:
        raise ProtocolError('UUID deve ser v4')
    return raw


def encode_blob(data):
    # Campos de tamanho variável usam dois bytes para indicar seu comprimento.
    if len(data) > 65535:
        raise ProtocolError('campo excede limite')
    return struct.pack('!H', len(data)) + data


def decode_blob(data, offset=0):
    if offset + 2 > len(data):
        raise ProtocolError('campo truncado')
    size = struct.unpack_from('!H', data, offset)[0]
    end = offset + 2 + size
    if end > len(data):
        raise ProtocolError('campo truncado')
    return data[offset + 2:end], end


def parse_e2e(payload):
    # O tamanho inclui cabeçalho, texto cifrado e tag GCM de 16 bytes.
    if not E2E_HEADER.size + 16 <= len(payload) <= E2E_HEADER.size + 16 + MAX_PLAINTEXT:
        raise ProtocolError('tamanho E2E inválido')
    nonce, sender, recipient, seq = E2E_HEADER.unpack_from(payload)
    validate_id(sender)
    validate_id(recipient)
    if sender == recipient:
        raise ProtocolError('destinatário igual ao remetente')
    # Os últimos oito bytes do nonce devem conter o mesmo contador do frame.
    if nonce[4:] != seq.to_bytes(8, 'big'):
        raise ProtocolError('nonce incompatível com contador')
    return nonce, sender, recipient, seq, payload[E2E_HEADER.size:]


def aad(sender, recipient, seq):
    # Estes campos ficam visíveis, mas sua integridade é protegida pelo GCM.
    return sender + recipient + seq.to_bytes(8, 'big')
