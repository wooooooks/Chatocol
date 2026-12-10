"""상대 찾기 (명세서 10장): HELLO로 묻고 HELLO_ACK로 답한다. 순수 로직.

이 두 메시지는 암호화도 인증도 하지 않는다. 목록을 보여 주는 용도일 뿐이고,
상대가 진짜인지는 이어지는 키 교환(9장)에서 확인한다.
"""
from __future__ import annotations

from typing import Optional

from .header import DiscardFrame, Header, MsgType, decode, encode

BROADCAST = b"\xff" * 6
MAX_NAME_BYTES = 64


def clean_name_text(text: str) -> str:
    """남이 보낸 이름은 그대로 화면에 찍지 않는다 (제어 문자로 화면을 속일 수 있음)."""
    shown = "".join(c for c in text if c.isprintable()).strip()
    return shown.encode("utf-8")[:MAX_NAME_BYTES].decode("utf-8", "ignore")


def hello(session_id: int) -> bytes:
    return encode(Header(MsgType.HELLO, session_id))


def hello_ack(session_id: int, name: str) -> bytes:
    return encode(Header(MsgType.HELLO_ACK, session_id), clean_name_text(name).encode("utf-8"))


def read_hello_ack(payload: bytes, session_id: int) -> Optional[str]:
    """내 HELLO에 대한 답이면 상대 이름을, 아니면 None."""
    try:
        h, body = decode(payload)
    except DiscardFrame:
        return None
    if h.msg_type is not MsgType.HELLO_ACK or h.session_id != session_id:
        return None
    return clean_name_text(body[:MAX_NAME_BYTES].decode("utf-8", "replace")) or "(이름 없음)"
