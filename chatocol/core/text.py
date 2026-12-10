"""글 메시지 보내기 (명세서 11장). sans-IO.

TextSender는 파일 Sender와 같은 모양이라 잠금 층(SecureSender)을 그대로 씌운다.
받는 쪽 처리는 SecureReceiver에 있다.

    [키 교환] → TEXT ──▶  ◀── TEXT_ACK
"""
from __future__ import annotations

from .actions import Action, Finished, Send
from .header import DiscardFrame, Header, MsgType, Reason, decode, encode
from .messages import decode_reason, encode_reason

MAX_TEXT_BYTES = 1400
RESEND = 1.0
GIVE_UP = 60.0  # 받는 쪽이 처음 만난 상대의 번호를 확인하는 시간 포함


class TextSender:
    def __init__(self, text: str, dst: bytes, session_id: int) -> None:
        self._body = text.encode("utf-8")
        if not 0 < len(self._body) <= MAX_TEXT_BYTES:
            raise ValueError(f"글은 1~{MAX_TEXT_BYTES}바이트여야 함")
        self.text = text
        self.dst = dst
        self.session_id = session_id
        self.result: Finished | None = None
        self._started = False
        self._retry_at = 0.0
        self._deadline = 0.0

    def start(self, now: float) -> list[Action]:
        if self._started:
            return []
        self._started = True
        self._retry_at = now + RESEND
        self._deadline = now + GIVE_UP
        return [self._send(MsgType.TEXT, self._body)]

    def next_timeout(self) -> float | None:
        if not self._started or self.result:
            return None
        return min(self._retry_at, self._deadline)

    def handle_timeout(self, now: float) -> list[Action]:
        if self.next_timeout() is None:
            return []
        if now >= self._deadline:
            return self._finish(False, Reason.OTHER, "상대 응답 없음")
        if now >= self._retry_at:
            self._retry_at = now + RESEND
            return [self._send(MsgType.TEXT, self._body)]
        return []

    def handle_frame(self, src: bytes, payload: bytes, now: float) -> list[Action]:
        if not self._started or self.result:
            return []
        try:
            h, body = decode(payload)
        except DiscardFrame:
            return []
        if h.session_id != self.session_id:
            return []
        if h.msg_type is MsgType.TEXT_ACK:
            return self._finish(True, Reason.OK, "전달됨")
        if h.msg_type is MsgType.REJECT:
            return self._finish(False, decode_reason(body), "상대가 받지 않음")
        return []

    def cancel(self, now: float) -> list[Action]:
        if not self._started or self.result:
            return []
        cancel, finished = self.abort(Reason.USER, "사용자가 취소함")
        return [cancel, finished]

    def abort(self, reason: Reason, detail: str) -> tuple[Send, Finished]:
        cancel = self._send(MsgType.CANCEL, encode_reason(reason))
        self._finish(False, reason, detail)
        assert self.result is not None
        return cancel, self.result

    def _send(self, t: MsgType, body: bytes) -> Send:
        return Send(self.dst, encode(Header(t, self.session_id), body))

    def _finish(self, ok: bool, reason: int, detail: str) -> list[Action]:
        self.result = Finished(self.session_id, ok, reason, detail)
        return [self.result]
