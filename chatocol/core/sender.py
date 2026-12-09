"""보내는 쪽(A) 상태 기계 (명세서 5장, 6-1장). sans-IO.

    [OFFERING] ─ACCEPT─▶ [SENDING] ─마지막 ACK─▶ [ENDING] ─END_ACK─▶ [DONE]
       │ 1초마다 OFFER 재전송     │ 500ms마다 재전송, 5번 넘으면 실패
       │ 30초 지나면 실패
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
ACCEPT_TIMEOUT = 30.0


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
        self._index = 0  # 지금 보내는(ACK를 기다리는) 조각 번호
        self._retries = 0
        self._retry_at = 0.0
        self._accept_deadline = 0.0

    @property
    def acked_chunks(self) -> int:
        """상대가 받았다고 확인한 조각 수 (진행률 표시용)."""
        return self._index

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
                return self._send_current(now)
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
                self._index = 0
                return self._next_or_end(now)

        elif self.state is SenderState.SENDING:
            if t is MsgType.ACK and h.seq == self._index:  # 규칙 2: 다른 순번 ACK는 무시
                self._index += 1
                return self._next_or_end(now)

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

    # ----- 내부 -----

    def _next_or_end(self, now: float) -> list[Action]:
        if self._index >= self.offer.chunk_count:
            self.state = SenderState.ENDING
        self._retries = 0
        return self._send_current(now)

    def _send_current(self, now: float) -> list[Action]:
        self._retry_at = now + ACK_TIMEOUT
        if self.state is SenderState.ENDING:
            return [self._send(MsgType.END, seq=self.offer.chunk_count)]
        chunk = self.store.read_chunk(self.path, self._index, self.offer.chunk_size)
        return [self._send(MsgType.DATA, seq=self._index, body=chunk)]

    def _send(self, t: MsgType, seq: int = 0, body: bytes = b"") -> Send:
        return Send(self.dst, encode(Header(t, self.session_id, seq), body))

    def _finish(self, ok: bool, reason: int, detail: str) -> list[Action]:
        self.state = SenderState.DONE
        self.result = Finished(self.session_id, ok, reason, detail)
        return [self.result]
