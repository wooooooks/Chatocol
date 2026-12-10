"""보내는 쪽(A) 상태 기계 (명세서 5장, 6-1장). sans-IO.

    [OFFERING] ─ACCEPT─▶ [SENDING] ─마지막 ACK─▶ [ENDING] ─END_ACK─▶ [DONE]
       │ 1초마다 OFFER 재전송     │ 확인 없이 WINDOW개까지 먼저 보냄 (Go-Back-N)
       │                          │ 500ms 동안 진전이 없으면 미확인 조각 전부 재전송, 5번 넘으면 실패
       │ 60초 지나면 실패
       └ REJECT ─▶ [DONE]

사용 예 (실행 루프):
    s = Sender(store, path, name, dst, session_id, transport.max_payload)
    run(s.start(now))
    받은 프레임마다   run(s.handle_frame(src, payload, now))
    s.next_timeout()이 지나면   run(s.handle_timeout(now))
    s.result 가 None이 아니면 끝
"""
from __future__ import annotations

from enum import Enum

from .actions import Action, Finished, Log, Send
from .header import HEADER_LEN, DiscardFrame, Header, MsgType, Reason, decode, encode
from .messages import Offer, decode_reason, encode_offer, encode_reason
from .ports import FileStore

DEFAULT_CHUNK_SIZE = 1400
AEAD_TAG_LEN = 16  # 암호화 단계에서 붙을 인증 태그 자리
ACK_TIMEOUT = 0.5
MAX_RETRIES = 5
OFFER_INTERVAL = 1.0
ACCEPT_TIMEOUT = 60.0
# 확인(ACK)을 기다리지 않고 한꺼번에 보내는 최대 조각 수.
# 와이파이 실측(2026-12-10): 16 → 약 1.7MB/s, 64 → 약 3MB/s. 128 이상은 빨라지지 않고 재전송이 생김
WINDOW = 64


def chunk_size_for(max_payload: int) -> int:
    """조각 크기 = min(1400, max_payload - 헤더 14 - 태그 16) (명세서 3장)."""
    size = min(DEFAULT_CHUNK_SIZE, max_payload - HEADER_LEN - AEAD_TAG_LEN)
    if size < 1:
        raise ValueError(f"max_payload가 너무 작음: {max_payload}")
    return size


class SenderState(Enum):
    READY = "준비"
    OFFERING = "수락 대기"
    SENDING = "조각 전송"
    ENDING = "END 보냄"
    DONE = "끝"


class Sender:
    def __init__(
        self,
        store: FileStore,
        path: str,
        name: str,
        dst: bytes,
        session_id: int,
        max_payload: int,
        window: int = WINDOW,
    ) -> None:
        self.store = store
        self.path = path
        self.dst = dst
        self.session_id = session_id
        size, sha256 = store.file_info(path)
        self.offer = Offer(size, sha256, chunk_size_for(max_payload), name)
        self._offer_body = encode_offer(self.offer)  # 이름 길이 등 여기서 검사됨
        self.state = SenderState.READY
        self.result: Finished | None = None
        self.window = window
        self._base = 0  # 아직 확인받지 못한 가장 앞 조각 번호
        self._next = 0  # 아직 한 번도 보내지 않은 첫 조각 번호
        self._retries = 0
        self._retry_at = 0.0
        self._accept_deadline = 0.0

    @property
    def acked_chunks(self) -> int:
        """상대가 받았다고 확인한 조각 수 (진행률 표시용)."""
        return self._base

    # ----- 사건 -----

    def start(self, now: float) -> list[Action]:
        if self.state is not SenderState.READY:
            return []
        self.state = SenderState.OFFERING
        self._accept_deadline = now + ACCEPT_TIMEOUT
        self._retry_at = now + OFFER_INTERVAL
        return [self._send(MsgType.OFFER, body=self._offer_body)]

    def next_timeout(self) -> float | None:
        if self.state is SenderState.OFFERING:
            return min(self._retry_at, self._accept_deadline)
        if self.state in (SenderState.SENDING, SenderState.ENDING):
            return self._retry_at
        return None

    def handle_timeout(self, now: float) -> list[Action]:
        if self.state is SenderState.OFFERING:
            if now >= self._accept_deadline:
                return self._finish(False, Reason.OTHER, "수락 대기 시간 초과")
            if now >= self._retry_at:
                self._retry_at = now + OFFER_INTERVAL
                return [self._send(MsgType.OFFER, body=self._offer_body)]
        elif self.state in (SenderState.SENDING, SenderState.ENDING):
            if now >= self._retry_at:
                if self._retries >= MAX_RETRIES:
                    return self._finish(False, Reason.OTHER, "상대 응답 없음 (재전송 횟수 초과)")
                self._retries += 1
                return self._resend(now)
        return []

    def handle_frame(self, src: bytes, payload: bytes, now: float) -> list[Action]:
        try:
            h, body = decode(payload)
        except DiscardFrame as e:
            return [Log(f"[A] 버림: {e}")]
        if h.session_id != self.session_id or self.state in (SenderState.READY, SenderState.DONE):
            return []  # 6-1장 규칙 1

        t = h.msg_type
        if t is MsgType.CANCEL:  # 규칙 4
            return self._finish(False, decode_reason(body), "상대가 취소함")

        if self.state is SenderState.OFFERING:
            if t is MsgType.REJECT:
                return self._finish(False, decode_reason(body), "상대가 거절함")
            if t is MsgType.ACCEPT:
                self.state = SenderState.SENDING
                self._base = self._next = 0
                return self._advance(now)

        elif self.state is SenderState.SENDING:
            # 규칙 2: 확인을 기다리는 범위의 ACK만 받는다.
            # 받는 쪽은 순서대로만 받으므로 ACK n은 n까지 모두 받았다는 뜻이다.
            if t is MsgType.ACK and self._base <= h.seq < self._next:
                self._base = h.seq + 1
                return self._advance(now)

        elif self.state is SenderState.ENDING:
            if t is MsgType.END_ACK:
                reason = decode_reason(body)
                if reason == Reason.OK:
                    return self._finish(True, reason, "전송 완료")
                return self._finish(False, reason, "상대가 파일 확인에 실패함")

        return []  # 규칙 3: 지금 상태에 맞지 않는 메시지

    def cancel(self, now: float) -> list[Action]:
        """사용자가 취소. CANCEL은 응답이 없으므로 한 번만 보낸다."""
        if self.state in (SenderState.READY, SenderState.DONE):
            return []
        cancel = self._send(MsgType.CANCEL, body=encode_reason(Reason.USER))
        return [cancel, *self._finish(False, Reason.USER, "사용자가 취소함")]

    def abort(self, reason: Reason, detail: str) -> tuple[Send, Finished]:
        """보내는 쪽 문제로 중단: (상대에게 보낼 CANCEL, 결과)."""
        cancel = self._send(MsgType.CANCEL, body=encode_reason(reason))
        self._finish(False, reason, detail)
        assert self.result is not None
        return cancel, self.result

    # ----- 내부 -----

    def _advance(self, now: float) -> list[Action]:
        """진전이 있을 때: 창에 빈 자리만큼 새 조각을 보내고, 다 확인받았으면 END."""
        self._retries = 0
        self._retry_at = now + ACK_TIMEOUT
        if self._base >= self.offer.chunk_count:
            self.state = SenderState.ENDING
            return [self._end()]
        actions: list[Action] = []
        try:
            while self._next < min(self.offer.chunk_count, self._base + self.window):
                actions.append(self._data(self._next))
                self._next += 1
        except OSError as e:
            return self._read_failed(e)
        return actions

    def _resend(self, now: float) -> list[Action]:
        """시간 초과: 확인받지 못한 것을 다시 보낸다."""
        self._retry_at = now + ACK_TIMEOUT
        if self.state is SenderState.ENDING:
            return [self._end()]
        try:
            return [self._data(i) for i in range(self._base, self._next)]
        except OSError as e:
            return self._read_failed(e)

    def _read_failed(self, e: OSError) -> list[Action]:
        """보내는 중에 파일을 읽을 수 없게 됨 (USB 분리 등): 상대에게 알리고 끝낸다."""
        return list(self.abort(Reason.OTHER, f"파일을 읽을 수 없음: {e}"))

    def _data(self, index: int) -> Send:
        chunk = self.store.read_chunk(self.path, index, self.offer.chunk_size)
        return self._send(MsgType.DATA, seq=index, body=chunk)

    def _end(self) -> Send:
        return self._send(MsgType.END, seq=self.offer.chunk_count)

    def _send(self, t: MsgType, seq: int = 0, body: bytes = b"") -> Send:
        return Send(self.dst, encode(Header(t, self.session_id, seq), body))

    def _finish(self, ok: bool, reason: int, detail: str) -> list[Action]:
        self.state = SenderState.DONE
        self.result = Finished(self.session_id, ok, reason, detail)
        return [self.result]
