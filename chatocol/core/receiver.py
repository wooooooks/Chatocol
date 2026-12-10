"""받는 쪽(B) 상태 기계 (명세서 5장, 6장). sans-IO.

    [대기] ─OFFER─▶ [ASKING] ─수락─▶ [RECEIVING] ─END─▶ 결과 END_ACK ─▶ [대기]
                       │ 거절/60초                   │ 10초 무응답이면 .part 삭제
                       ▼
                    REJECT

- 한 번에 한 건만 받는다. 다른 세션의 OFFER에는 REJECT(BUSY).
- 끝난 세션은 10초 동안 기억한다(remembered). 같은 세션의 OFFER/END가 다시 오면
  그때 보낸 REJECT/END_ACK를 그대로 다시 보낸다. 기억 중이어도 새 세션은 받는다.

사용 예 (실행 루프):
    r = Receiver(store, transport.max_payload)
    받은 프레임마다   run(r.handle_frame(src, payload, now))
    AskUser 를 받으면 사용자에게 묻고, 답이 오면   run(r.answer(session_id, ok, now))
    r.next_timeout()이 지나면   run(r.handle_timeout(now))
"""
from __future__ import annotations

import errno
import hashlib
from dataclasses import dataclass, field
from enum import Enum

from .actions import Action, AskUser, Finished, Log, Send
from .filename import BadName, clean_name
from .header import HEADER_LEN, DiscardFrame, Header, MsgType, Reason, decode, encode
from .messages import BadOffer, Offer, decode_offer, decode_reason, encode_reason
from .ports import FileStore

USER_TIMEOUT = 60.0  # 처음 만난 상대의 번호를 비교하는 시간 포함
IDLE_TIMEOUT = 10.0
REMEMBER_TIME = 10.0


class Phase(Enum):
    ASKING = "수락 판단"
    RECEIVING = "수신 중"


@dataclass
class _Active:
    session_id: int
    src: bytes
    offer: Offer
    name: str  # 검사를 마친 이름
    phase: Phase
    deadline: float  # ASKING: 사용자 답 마감, RECEIVING: 무응답 정리 시각
    expected: int = 0  # 다음에 기다리는 조각 번호
    accept_frame: bytes = b""
    # 받는 쪽은 순서대로만 받아 쓰므로 받으면서 해시를 이어 계산한다.
    # END에서 .part 전체를 다시 읽으면 큰 파일은 몇 초가 걸려 A가 재전송 끝에 포기한다.
    hasher: "hashlib._Hash" = field(default_factory=hashlib.sha256)


@dataclass
class _Memory:
    responses: dict[MsgType, bytes] = field(default_factory=dict)  # 이 메시지가 다시 오면 → 이 프레임
    expires: float = 0.0


class Receiver:
    def __init__(
        self,
        store: FileStore,
        max_payload: int,
        *,
        user_timeout: float = USER_TIMEOUT,
        idle_timeout: float = IDLE_TIMEOUT,
        remember_time: float = REMEMBER_TIME,
    ) -> None:
        self.store = store
        self.max_payload = max_payload
        self.user_timeout = user_timeout
        self.idle_timeout = idle_timeout
        self.remember_time = remember_time
        self.active: _Active | None = None
        self._remembered: dict[int, _Memory] = {}

    def knows(self, session_id: int) -> bool:
        """진행 중이거나 아직 기억하는 세션인가 (잠금 층이 키를 버려도 되는지 판단)."""
        if self.active and self.active.session_id == session_id:
            return True
        return session_id in self._remembered

    # ----- 사건 -----

    def next_timeout(self) -> float | None:
        times = [m.expires for m in self._remembered.values()]
        if self.active:
            times.append(self.active.deadline)
        return min(times) if times else None

    def handle_timeout(self, now: float) -> list[Action]:
        self._forget_expired(now)
        a = self.active
        if not a or now < a.deadline:
            return []
        if a.phase is Phase.ASKING:  # 6장 규칙 6: 시간 안에 답이 없으면 거절
            return self._reject_active(Reason.USER, "사용자 응답 시간 초과", now)
        # 상대가 사라졌으니 지금 보내지는 않고, 늦게 END가 오면 실패로 답하도록 기억만 한다
        return self._fail_active(Reason.OTHER, "상대 무응답", now, reply=False)

    def handle_frame(self, src: bytes, payload: bytes, now: float) -> list[Action]:
        try:
            h, body = decode(payload)
        except DiscardFrame as e:
            return [Log(f"[B] 버림: {e}")]
        self._forget_expired(now)

        memory = self._remembered.get(h.session_id)
        if memory is not None:  # 끝난 세션: 같은 질문엔 같은 답, 나머지는 무시
            frame = memory.responses.get(h.msg_type)
            return [Send(src, frame)] if frame else []

        a = self.active
        if a and h.session_id == a.session_id:
            return self._on_active(a, src, h, body, now)
        if h.msg_type is MsgType.OFFER:
            if a:  # 6장 규칙 2: 다른 전송 중
                return [Send(src, self._frame(MsgType.REJECT, h.session_id, body=encode_reason(Reason.BUSY)))]
            return self._on_new_offer(src, h.session_id, body, now)
        return []  # 6장 규칙 1: 내 세션이 아님

    def answer(self, session_id: int, accept: bool, now: float) -> list[Action]:
        a = self.active
        if not a or a.session_id != session_id or a.phase is not Phase.ASKING:
            return []  # 이미 시간 초과 등으로 끝난 질문
        if not accept:
            return self._reject_active(Reason.USER, "사용자가 거절함", now)
        try:
            self.store.open_part(a.name, a.offer.file_size, a.offer.chunk_size)
        except OSError as e:
            return self._reject_active(_os_reason(e), f".part를 만들 수 없음: {e}", now)
        a.phase = Phase.RECEIVING
        a.deadline = now + self.idle_timeout
        a.accept_frame = self._frame(MsgType.ACCEPT, a.session_id)
        return [Send(a.src, a.accept_frame)]

    def cancel(self, now: float) -> list[Action]:
        """사용자가 취소 (예: Ctrl+C). 받는 중이면 CANCEL을 한 번 보내고 .part를 지운다.

        묻는 중이면 거절(REJECT 0x01)로 처리한다.
        """
        a = self.active
        if not a:
            return []
        if a.phase is Phase.ASKING:
            return self._reject_active(Reason.USER, "사용자가 취소함", now)
        cancel = Send(a.src, self._frame(MsgType.CANCEL, a.session_id, body=encode_reason(Reason.USER)))
        return [cancel, *self._fail_active(Reason.USER, "사용자가 취소함", now, remember=False)]

    # ----- 새 OFFER -----

    def _on_new_offer(self, src: bytes, session_id: int, body: bytes, now: float) -> list[Action]:
        try:
            offer = decode_offer(body)
        except BadOffer as e:
            return self._reject_new(src, session_id, e.reason, f"잘못된 OFFER: {e.detail}", now)
        if HEADER_LEN + offer.chunk_size > self.max_payload:
            return self._reject_new(
                src, session_id, Reason.BAD_OFFER,
                f"조각 크기 {offer.chunk_size}B가 max_payload {self.max_payload}B를 넘음", now,
            )
        try:
            name = clean_name(offer.name)
        except BadName as e:
            return self._reject_new(src, session_id, Reason.BAD_NAME, str(e), now)

        self.active = _Active(session_id, src, offer, name, Phase.ASKING, now + self.user_timeout)
        return [AskUser(session_id, src, name, offer.file_size)]

    # ----- 진행 중인 세션 -----

    def _on_active(self, a: _Active, src: bytes, h: Header, body: bytes, now: float) -> list[Action]:
        t = h.msg_type
        if t is MsgType.CANCEL:
            return self._fail_active(decode_reason(body), "상대가 취소함", now, remember=False)
        if t is MsgType.OFFER:  # 다시 온 OFFER (6장 규칙 2)
            return [Send(src, a.accept_frame)] if a.phase is Phase.RECEIVING else []
        if a.phase is not Phase.RECEIVING:
            return []
        if t is MsgType.DATA:
            return self._on_data(a, src, h.seq, body, now)
        if t is MsgType.END:
            return self._on_end(a, src, h.seq, now)
        return []

    def _on_data(self, a: _Active, src: bytes, seq: int, body: bytes, now: float) -> list[Action]:
        if len(body) > a.offer.chunk_size:  # 6장 규칙 8
            return [Log(f"[B] 버림: 조각 {seq}이 조각 크기보다 큼 ({len(body)}B)")]
        a.deadline = now + self.idle_timeout
        ack = Send(src, self._frame(MsgType.ACK, a.session_id, seq))
        if seq < a.expected:  # 이미 받은 조각: 쓰지 않고 ACK만 (ACK가 사라졌던 경우)
            return [ack]
        if seq > a.expected or seq >= a.offer.chunk_count:
            return []  # 앞 조각이 빠짐: 보내는 쪽이 다시 보낼 때까지 무시
        try:
            self.store.write_chunk(a.name, seq, body)
        except OSError as e:
            reason = _os_reason(e)
            cancel = Send(src, self._frame(MsgType.CANCEL, a.session_id, body=encode_reason(reason)))
            return [cancel, *self._fail_active(reason, f"조각을 쓸 수 없음: {e}", now, remember=False)]
        a.hasher.update(body)
        a.expected += 1
        return [ack]

    def _on_end(self, a: _Active, src: bytes, seq: int, now: float) -> list[Action]:
        count = a.offer.chunk_count
        if seq != count or a.expected != count:  # 6장 규칙 9
            return self._fail_active(Reason.OTHER, f"조각 수 불일치: END {seq}, 받은 수 {a.expected}", now)
        if a.hasher.digest() != a.offer.sha256:
            return self._fail_active(Reason.HASH_MISMATCH, "해시 불일치", now)
        try:
            saved = self.store.commit(a.name)
        except OSError as e:  # 파일이 잠김, 디스크 문제 등
            return self._fail_active(_os_reason(e), f"저장 실패: {e}", now)
        frame = self._frame(MsgType.END_ACK, a.session_id, body=encode_reason(Reason.OK))
        self._remember(a.session_id, MsgType.END, frame, now)
        self.active = None
        return [Send(src, frame), Finished(a.session_id, True, Reason.OK, "수신 완료", saved)]

    # ----- 끝내기 -----

    def _reject_new(self, src: bytes, session_id: int, reason: Reason, detail: str, now: float) -> list[Action]:
        frame = self._frame(MsgType.REJECT, session_id, body=encode_reason(reason))
        self._remember(session_id, MsgType.OFFER, frame, now)
        return [Send(src, frame), Log(f"[B] 거절 0x{reason:02X}: {detail}")]

    def _reject_active(self, reason: Reason, detail: str, now: float) -> list[Action]:
        a = self.active
        assert a is not None
        self.active = None
        frame = self._frame(MsgType.REJECT, a.session_id, body=encode_reason(reason))
        self._remember(a.session_id, MsgType.OFFER, frame, now)
        return [Send(a.src, frame), Finished(a.session_id, False, reason, detail)]

    def _fail_active(
        self, reason: int, detail: str, now: float, *, remember: bool = True, reply: bool = True
    ) -> list[Action]:
        """수신 중 실패. .part를 지운다.

        remember: 실패 END_ACK를 기억해서, 같은 세션의 END가 오면 그것으로 답한다.
        reply: 실패 END_ACK를 지금 바로 보낸다 (remember일 때만 의미 있음).
        """
        a = self.active
        assert a is not None
        self.active = None
        actions: list[Action] = []
        if a.phase is Phase.RECEIVING:
            try:
                self.store.discard(a.name)
            except OSError as e:  # 못 지워도 프로그램은 계속 돌아야 한다
                actions.append(Log(f"[B] .part를 지우지 못함: {e}"))
        if remember:
            frame = self._frame(MsgType.END_ACK, a.session_id, body=encode_reason(reason))
            self._remember(a.session_id, MsgType.END, frame, now)
            if reply:
                actions.append(Send(a.src, frame))
        # Finished를 마지막에 둔다 (화면이 결과를 마지막으로 보여 주게)
        return [*actions, Finished(a.session_id, False, reason, detail)]

    def _remember(self, session_id: int, trigger: MsgType, frame: bytes, now: float) -> None:
        self._remembered[session_id] = _Memory({trigger: frame}, now + self.remember_time)

    def _forget_expired(self, now: float) -> None:
        for sid in [s for s, m in self._remembered.items() if now >= m.expires]:
            del self._remembered[sid]

    def _frame(self, t: MsgType, session_id: int, seq: int = 0, body: bytes = b"") -> bytes:
        return encode(Header(t, session_id, seq), body)


def _os_reason(e: OSError) -> Reason:
    return Reason.NO_SPACE if e.errno == errno.ENOSPC else Reason.OTHER
