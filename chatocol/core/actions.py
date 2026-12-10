"""상태 기계가 돌려주는 "할 일" (sans-IO).

상태 기계(sender, receiver)는 직접 보내거나 기다리지 않는다. 사건을 받으면
할 일 목록을 돌려주고, 바깥의 실행 루프가 실제로 처리한다.

    사건 (넣는 것)                     할 일 (나오는 것)
    handle_frame(src, payload, now)    Send        프레임 보내기
    handle_timeout(now)                AskUser     사용자에게 수락 여부 묻기
    answer(session_id, accept, now)    Finished    전송 한 건이 끝남 (성공/실패)
    cancel(now)                        Log         기록만 할 것 (버린 프레임 등)

시간은 now(초, 숫자)로 넘겨받는다. 다음에 깨워야 할 시각은 next_timeout()으로 묻는다.
파일 읽기·쓰기는 주입받은 FileStore 포트로 한다 (로컬이고 즉시 끝나므로 할 일로 빼지 않음).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Union


@dataclass(frozen=True)
class Send:
    dst: bytes
    payload: bytes


@dataclass(frozen=True)
class AskUser:
    session_id: int
    src: bytes
    name: str  # 검사를 마친 안전한 이름
    file_size: int
    safety: tuple[str, ...] = ()  # 처음 만난 상대면 비교할 번호 두 줄 (명세서 9-6)
    key_changed: bool = False  # 전에 확인한 상대의 키가 바뀜


@dataclass(frozen=True)
class AskTrust:
    """처음 만난 상대의 번호가 맞는지 사용자에게 묻기 (파일 보내기, 글 주고받기)."""

    session_id: int
    peer: bytes
    safety: tuple[str, ...]
    key_changed: bool


@dataclass(frozen=True)
class GotText:
    """글 메시지를 받음."""

    src: bytes
    text: str
    session_id: int = 0  # 이 글의 번호 ("읽었어"를 보낼 때 쓴다)


@dataclass(frozen=True)
class GotRead:
    """상대가 내 글을 읽었다는 알림을 받음."""

    src: bytes
    session_ids: tuple[int, ...]  # 읽은 글들의 번호


@dataclass(frozen=True)
class Finished:
    session_id: int
    ok: bool
    reason: int  # header.Reason 값 (모르는 코드일 수도 있음)
    detail: str
    saved_name: Optional[str] = None  # 받는 쪽 성공 시 실제 저장 이름


@dataclass(frozen=True)
class Log:
    text: str


Action = Union[Send, AskUser, AskTrust, GotText, GotRead, Finished, Log]
