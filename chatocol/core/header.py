"""Chatocol 헤더 변환기: 바이트 <-> 필드 (명세서 3장, 4장).

헤더 14바이트, 모든 숫자는 빅엔디안.

    오프셋  크기  필드
    0       1B    버전 (상위 4비트 주 버전, 하위 4비트 부 버전)
    1       1B    메시지 종류
    2       1B    플래그 (비트 0 = 암호화됨)
    3       1B    예약 (보낼 때 0, 받을 때 무시)
    4       4B    세션 ID
    8       4B    순번
    12      2B    데이터 길이
    14      ...   데이터
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from enum import IntEnum

HEADER_LEN = 14
VERSION = 0x10  # 주 1, 부 0
MAJOR_VERSION = VERSION >> 4
FLAG_ENCRYPTED = 0x01
MAX_DATA_LEN = 0xFFFF  # 데이터 길이 필드 2B
MAX_U32 = 0xFFFF_FFFF

_HEADER = struct.Struct(">BBBBIIH")
assert _HEADER.size == HEADER_LEN


class MsgType(IntEnum):
    """메시지 종류 (명세서 4장). 0x01~0x0F 파일 전송, 0x10~0x1F 연결·키 교환."""

    OFFER = 0x01
    ACCEPT = 0x02
    REJECT = 0x03
    DATA = 0x04
    ACK = 0x05
    END = 0x06
    END_ACK = 0x07
    CANCEL = 0x08
    KEY_INIT = 0x10
    KEY_RESP = 0x11
    HELLO = 0x12
    HELLO_ACK = 0x13
    TEXT = 0x20
    TEXT_ACK = 0x21
    READ = 0x22


class Reason(IntEnum):
    """REJECT, END_ACK, CANCEL에 담는 이유·결과 코드 (명세서 4장)."""

    OK = 0x00
    USER = 0x01
    BUSY = 0x02
    NO_SPACE = 0x03
    HASH_MISMATCH = 0x04
    BAD_NAME = 0x05
    BAD_OFFER = 0x06
    OTHER = 0xFF


class DiscardFrame(Exception):
    """해석 규칙 1~4에 걸려 버린 프레임.

    부르는 쪽은 이유를 기록만 하고 **응답하지 않는다** (해석 규칙 5).
    """


@dataclass(frozen=True)
class Header:
    msg_type: MsgType
    session_id: int
    seq: int = 0
    flags: int = 0
    version: int = VERSION

    @property
    def encrypted(self) -> bool:
        return bool(self.flags & FLAG_ENCRYPTED)


def _check(name: str, value: int, maximum: int) -> None:
    if not 0 <= value <= maximum:
        raise ValueError(f"{name} 범위 초과: {value} (0~{maximum})")


def encode(header: Header, data: bytes = b"") -> bytes:
    """헤더 + 데이터를 바이트로 만든다. 예약 바이트는 항상 0이다.

    값이 필드 크기를 넘거나 모르는 종류면 ValueError.
    """
    msg_type = MsgType(header.msg_type)  # 모르는 종류는 보내지 않는다
    _check("버전", header.version, 0xFF)
    _check("플래그", header.flags, 0xFF)
    _check("세션 ID", header.session_id, MAX_U32)
    _check("순번", header.seq, MAX_U32)
    _check("데이터 길이", len(data), MAX_DATA_LEN)
    return _HEADER.pack(
        header.version,
        msg_type,
        header.flags,
        0,
        header.session_id,
        header.seq,
        len(data),
    ) + bytes(data)


def decode(frame: bytes) -> tuple[Header, bytes]:
    """받은 바이트를 (헤더, 데이터)로 나눈다.

    해석 규칙 (명세서 3장):
      1. 주 버전이 다르면 버린다. 부 버전이 더 높으면 받아들인다.
         모르는 플래그 비트는 값만 보관하고 동작에는 쓰지 않는다.
      2. 모르는 메시지 종류는 버린다.
      3. 예약 바이트는 무시한다.
      4. 데이터 길이가 실제 데이터보다 크면 잘린 프레임이므로 버린다.
         작으면 남는 바이트(이더넷 0 채움)를 잘라낸다.
    버릴 때는 DiscardFrame을 낸다.
    """
    frame = bytes(frame)
    if len(frame) < HEADER_LEN:
        raise DiscardFrame(f"헤더보다 짧음: {len(frame)}B")

    version, raw_type, flags, _reserved, session_id, seq, length = _HEADER.unpack_from(frame)

    if version >> 4 != MAJOR_VERSION:
        raise DiscardFrame(f"주 버전이 다름: 0x{version:02X}")
    try:
        msg_type = MsgType(raw_type)
    except ValueError:
        raise DiscardFrame(f"모르는 메시지 종류: 0x{raw_type:02X}") from None

    body = frame[HEADER_LEN:]
    if length > len(body):
        raise DiscardFrame(f"잘린 프레임: 길이 필드 {length}B, 실제 {len(body)}B")

    header = Header(msg_type, session_id, seq, flags, version)
    return header, body[:length]
