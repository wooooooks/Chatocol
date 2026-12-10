"""암호화와 상대 인증 (명세서 9장). 네트워크도 파일도 모르는 순수 계산.

암호 알고리즘은 직접 만들지 않고 cryptography 라이브러리의 부품을 조립만 한다.

    보내는 쪽(A)                          받는 쪽(B)
    h = Handshake(identity, session_id)
    h.init_body  ───── KEY_INIT ─────▶   resp, peer_a, channel = respond(identity, session_id, init_body)
    peer_b, channel = h.finish(resp) ◀── KEY_RESP

    이후   channel.seal(header, data) → 보낼 바이트,   channel.open(받은 바이트) → (header, data)
"""
from __future__ import annotations

import hashlib
from dataclasses import replace

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .header import FLAG_ENCRYPTED, HEADER_LEN, DiscardFrame, Header, MsgType, decode, encode

KEY_LEN = 32
SIG_LEN = 64
TAG_LEN = 16
KEY_BODY_LEN = KEY_LEN * 2 + SIG_LEN  # KEY_INIT, KEY_RESP 데이터 128B
FINGERPRINT_BYTES = 12
_INIT_LABEL = b"chatocol-v1 init"
_RESP_LABEL = b"chatocol-v1 resp"
_KDF_INFO = b"chatocol v1 keys"
_DATA_MEMORY = 256  # 재전송을 허용하는 최근 DATA 조각 수 (보내는 창 64보다 커야 함)


class CryptoError(DiscardFrame):
    """서명·인증 실패 등. 응답하지 않고 버린다."""


class NonceReuse(Exception):
    """같은 (종류, 순번)으로 다른 내용을 보내려 함. 전송을 실패시켜야 한다."""


class Identity:
    """이 PC의 신원 키 (Ed25519). 개인 키는 화면·로그에 내보내지 않는다."""

    def __init__(self, private_bytes: bytes) -> None:
        self._key = Ed25519PrivateKey.from_private_bytes(private_bytes)
        self.public = self._key.public_key().public_bytes_raw()

    @classmethod
    def generate(cls) -> "Identity":
        return cls(Ed25519PrivateKey.generate().private_bytes_raw())

    def private_bytes(self) -> bytes:
        """저장할 때만 쓴다."""
        return self._key.private_bytes_raw()

    def sign(self, message: bytes) -> bytes:
        return self._key.sign(message)


def fingerprint(public: bytes) -> str:
    """사람이 눈으로 비교하는 번호: 4자리씩 6묶음."""
    text = hashlib.sha256(public).digest()[:FINGERPRINT_BYTES].hex().upper()
    return " ".join(text[i:i + 4] for i in range(0, len(text), 4))


def safety_lines(public_a: bytes, public_b: bytes) -> list[str]:
    """두 사람의 번호를 정렬해서 돌려준다. 양쪽 화면에 똑같이 보인다."""
    return sorted([fingerprint(public_a), fingerprint(public_b)])


def _verify(public: bytes, signature: bytes, message: bytes) -> None:
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
    except (InvalidSignature, ValueError):
        raise CryptoError("서명이 맞지 않음") from None


def _split(body: bytes) -> tuple[bytes, bytes, bytes]:
    if len(body) != KEY_BODY_LEN:
        raise CryptoError(f"키 교환 데이터 길이가 다름: {len(body)}B")
    return body[:32], body[32:64], body[64:]


def _channel_keys(
    ephemeral: X25519PrivateKey, peer_ephemeral: bytes, session_id: int, init_body: bytes, resp_body: bytes
) -> tuple[bytes, bytes]:
    """(A→B 키, B→A 키). salt에 주고받은 내용 전체가 들어간다."""
    try:
        shared = ephemeral.exchange(X25519PublicKey.from_public_bytes(peer_ephemeral))
    except ValueError:
        raise CryptoError("상대의 임시 키가 올바르지 않음") from None
    salt = hashlib.sha256(session_id.to_bytes(4, "big") + init_body + resp_body).digest()
    keys = HKDF(algorithm=hashes.SHA256(), length=KEY_LEN * 2, salt=salt, info=_KDF_INFO).derive(shared)
    return keys[:KEY_LEN], keys[KEY_LEN:]


class Handshake:
    """키 교환을 시작하는 쪽(A). 재전송할 때는 같은 init_body를 다시 보낸다."""

    def __init__(self, identity: Identity, session_id: int) -> None:
        self.session_id = session_id
        self._ephemeral = X25519PrivateKey.generate()
        keys = identity.public + self._ephemeral.public_key().public_bytes_raw()
        self.init_body = keys + identity.sign(_INIT_LABEL + session_id.to_bytes(4, "big") + keys)

    def finish(self, resp_body: bytes) -> tuple[bytes, "Channel"]:
        """KEY_RESP를 검사하고 (상대 신원 공개키, 채널)을 돌려준다."""
        peer, peer_ephemeral, signature = _split(resp_body)
        _verify(
            peer, signature,
            _RESP_LABEL + self.session_id.to_bytes(4, "big") + self.init_body + peer + peer_ephemeral,
        )
        a_to_b, b_to_a = _channel_keys(
            self._ephemeral, peer_ephemeral, self.session_id, self.init_body, resp_body
        )
        return peer, Channel(self.session_id, a_to_b, b_to_a)


def respond(identity: Identity, session_id: int, init_body: bytes) -> tuple[bytes, bytes, "Channel"]:
    """받는 쪽(B). (KEY_RESP 데이터, 상대 신원 공개키, 채널)을 돌려준다.

    같은 세션의 KEY_INIT이 다시 오면 다시 부르지 말고 처음 만든 응답을 다시 보낸다.
    """
    peer, peer_ephemeral, signature = _split(init_body)
    sid = session_id.to_bytes(4, "big")
    _verify(peer, signature, _INIT_LABEL + sid + peer + peer_ephemeral)
    ephemeral = X25519PrivateKey.generate()
    keys = identity.public + ephemeral.public_key().public_bytes_raw()
    resp_body = keys + identity.sign(_RESP_LABEL + sid + init_body + keys)
    a_to_b, b_to_a = _channel_keys(ephemeral, peer_ephemeral, session_id, init_body, resp_body)
    return resp_body, peer, Channel(session_id, b_to_a, a_to_b)


def _nonce(msg_type: int, seq: int) -> bytes:
    return bytes([msg_type]) + bytes(7) + seq.to_bytes(4, "big")


class Channel:
    """세션 하나의 잠금/풀기. 방향마다 키가 다르다."""

    def __init__(self, session_id: int, send_key: bytes, recv_key: bytes) -> None:
        self.session_id = session_id
        self._send = ChaCha20Poly1305(send_key)
        self._recv = ChaCha20Poly1305(recv_key)
        self._sealed: dict[tuple[int, int], bytes] = {}  # (종류, 순번) → 보낸 내용의 해시
        self._top_data = -1

    def seal(self, header: Header, data: bytes = b"") -> bytes:
        """암호화한 프레임(헤더 + 암호문 + 태그). 헤더도 변조 검사 대상이다."""
        if header.session_id != self.session_id:
            raise ValueError("다른 세션의 헤더")
        header = replace(header, flags=header.flags | FLAG_ENCRYPTED)
        head = encode(header, bytes(len(data) + TAG_LEN))[:HEADER_LEN]
        self._check_reuse(header.msg_type, header.seq, head + data)
        return head + self._send.encrypt(_nonce(header.msg_type, header.seq), bytes(data), head)

    def open(self, frame: bytes) -> tuple[Header, bytes]:
        """받은 프레임을 푼다. 암호화가 안 됐거나 조금이라도 바뀌었으면 CryptoError."""
        header, body = decode(frame)
        if not header.encrypted:
            raise CryptoError("암호화되지 않은 프레임")
        if header.session_id != self.session_id:
            raise CryptoError("다른 세션의 프레임")
        try:
            data = self._recv.decrypt(
                _nonce(header.msg_type, header.seq), body, bytes(frame[:HEADER_LEN])
            )
        except InvalidTag:
            raise CryptoError("인증 실패 (바뀌었거나 위조됨)") from None
        return header, data

    def _check_reuse(self, msg_type: int, seq: int, content: bytes) -> None:
        """nonce는 (종류, 순번)으로 정해지므로, 같은 nonce에 다른 내용이 가지 않게 막는다."""
        key = (int(msg_type), seq)
        digest = hashlib.sha256(content).digest()
        known = self._sealed.get(key)
        if known is not None:
            if known != digest:
                raise NonceReuse(f"{MsgType(msg_type).name} {seq}번의 내용이 처음과 다름")
            return
        if msg_type == MsgType.DATA:
            if seq <= self._top_data:  # 기억에서 지운 오래된 조각: 같은지 확인할 수 없으니 거부
                raise NonceReuse(f"DATA {seq}번은 다시 보낼 수 없음")
            self._top_data = seq
            self._sealed.pop((int(MsgType.DATA), seq - _DATA_MEMORY), None)
        self._sealed[key] = digest
