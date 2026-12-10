"""잠금 층: 상태 기계(sender, receiver)를 감싸서 암호화한다 (명세서 9장). sans-IO.

안쪽 상태 기계는 암호화를 모른다. 이 층이
  - 먼저 키 교환을 하고 (KEY_INIT / KEY_RESP),
  - 처음 만난 상대면 번호를 확인받고,
  - 안에서 나오는 프레임은 잠그고, 밖에서 온 프레임은 풀어서 안에 넘긴다.
실행 루프에서는 안쪽 상태 기계와 똑같이 쓴다.
"""
from __future__ import annotations

from dataclasses import dataclass, replace

from .actions import Action, AskTrust, AskUser, Finished, GotRead, GotText, Log, Send
from .crypto import Channel, CryptoError, Handshake, Identity, NonceReuse, respond, safety_lines
from .discovery import hello_ack
from .header import FLAG_ENCRYPTED, DiscardFrame, Header, MsgType, Reason, decode, encode
from .messages import decode_reason, encode_reason
from .ports import PeerStore
from .receiver import Phase, Receiver
from .sender import Sender
from .text import read_ids

KEY_INTERVAL = 1.0
KEY_TIMEOUT = 10.0
CONFIRM_TIMEOUT = 60.0  # A가 번호를 비교하는 시간
PENDING_TIME = 65.0  # B가 키 교환 뒤 OFFER를 기다리는 시간
CLOSING_TIME = 10.0  # B가 "바쁨" 거절을 다시 보내 줄 수 있는 시간
MAX_PENDING = 8


def _unlock(channel: Channel, payload: bytes) -> tuple[Header, bytes]:
    """잠긴 프레임을 풀어, 안쪽 상태 기계가 읽는 평문 프레임으로 바꾼다."""
    h, data = channel.open(payload)
    return h, encode(replace(h, flags=h.flags & ~FLAG_ENCRYPTED), data)


def _lock(channel: Channel, send: Send) -> Send:
    h, data = decode(send.payload)
    return Send(send.dst, channel.seal(h, data))


class SecureSender:
    """보내는 쪽: [키 교환] → (처음이면 [번호 확인]) → 안쪽 Sender로 전송."""

    def __init__(self, sender: Sender, identity: Identity, peers: PeerStore) -> None:
        self.inner = sender
        self.peers = peers
        self.identity = identity
        self._handshake = Handshake(identity, sender.session_id)
        self._channel: Channel | None = None
        self._peer_key = b""
        self._phase = "ready"  # ready → keying → (confirming) → transfer
        self._deadline = 0.0
        self._retry_at = 0.0
        self._busy = False
        self._result: Finished | None = None

    # ----- 화면에서 보는 것 -----

    @property
    def result(self) -> Finished | None:
        return self._result or self.inner.result

    @property
    def offer(self):
        return self.inner.offer

    @property
    def acked_chunks(self) -> int:
        return self.inner.acked_chunks

    # ----- 사건 -----

    def start(self, now: float) -> list[Action]:
        if self._phase != "ready":
            return []
        self._phase = "keying"
        self._deadline = now + KEY_TIMEOUT
        self._retry_at = now + KEY_INTERVAL
        return [self._key_init()]

    def next_timeout(self) -> float | None:
        if self.result is not None:
            return None
        if self._phase == "keying":
            return min(self._retry_at, self._deadline)
        if self._phase == "confirming":
            return self._deadline
        return self.inner.next_timeout()

    def handle_timeout(self, now: float) -> list[Action]:
        if self.result is not None:
            return []
        if self._phase == "keying":
            if now >= self._deadline:
                if self._busy:
                    return self._fail(Reason.BUSY, "상대가 바쁨")
                return self._fail(Reason.OTHER, "상대 응답 없음 (받기를 켰는지, 같은 버전인지 확인)")
            if now >= self._retry_at:
                self._retry_at = now + KEY_INTERVAL
                return [self._key_init()]
            return []
        if self._phase == "confirming":
            return self._fail(Reason.USER, "번호 확인 시간 초과") if now >= self._deadline else []
        return self._outgoing(self.inner.handle_timeout(now))

    def handle_frame(self, src: bytes, payload: bytes, now: float) -> list[Action]:
        if self.result is not None or src != self.inner.dst:
            return []
        try:
            h, body = decode(payload)
            if h.session_id != self.inner.session_id:
                return []
            if self._phase == "keying":
                return self._on_keying(h, body, now)
            if self._phase != "transfer":
                return []
            assert self._channel is not None
            _, plain = _unlock(self._channel, payload)
        except DiscardFrame as e:
            return [Log(f"[A] 버림: {e}")]
        return self._outgoing(self.inner.handle_frame(src, plain, now))

    def answer_trust(self, accept: bool, now: float) -> list[Action]:
        """처음 만난(또는 키가 바뀐) 상대의 번호를 사용자가 확인한 결과."""
        if self._phase != "confirming" or self.result is not None:
            return []
        if not accept:
            return self._fail(Reason.USER, "번호가 다르다고 답함")
        self.peers.trust(self.inner.dst, self._peer_key)
        return self._begin(now)

    def cancel(self, now: float) -> list[Action]:
        if self.result is not None or self._phase == "ready":
            return []
        if self._phase != "transfer":
            return self._fail(Reason.USER, "사용자가 취소함")
        return self._outgoing(self.inner.cancel(now))

    # ----- 내부 -----

    def _key_init(self) -> Send:
        header = Header(MsgType.KEY_INIT, self.inner.session_id)
        return Send(self.inner.dst, encode(header, self._handshake.init_body))

    def _on_keying(self, h: Header, body: bytes, now: float) -> list[Action]:
        if h.msg_type is MsgType.REJECT and not h.encrypted:
            # 위조할 수 있는 알림이라 바로 끝내지 않고, 시간 초과 때 이유로만 쓴다
            self._busy = self._busy or decode_reason(body) == Reason.BUSY
            return []
        if h.msg_type is not MsgType.KEY_RESP:
            return []
        self._peer_key, self._channel = self._handshake.finish(body)
        known = self.peers.peer_key(self.inner.dst)
        if known == self._peer_key:
            return self._begin(now)
        self._phase = "confirming"
        self._deadline = now + CONFIRM_TIMEOUT
        lines = tuple(safety_lines(self.identity.public, self._peer_key))
        return [AskTrust(self.inner.session_id, self.inner.dst, lines, known is not None)]

    def _begin(self, now: float) -> list[Action]:
        self._phase = "transfer"
        return self._outgoing(self.inner.start(now))

    def _outgoing(self, actions: list[Action]) -> list[Action]:
        assert self._channel is not None
        out: list[Action] = []
        for act in actions:
            if not isinstance(act, Send):
                out.append(act)
                continue
            try:
                out.append(_lock(self._channel, act))
            except NonceReuse as e:
                # 보내는 중에 파일이 수정됨: 같은 번호로 다른 내용을 보내면 암호가 약해진다
                cancel, finished = self.inner.abort(Reason.OTHER, f"보내는 중에 파일이 바뀜 ({e})")
                return [*out, _lock(self._channel, cancel), finished]
        return out

    def _fail(self, reason: int, detail: str) -> list[Action]:
        self._result = Finished(self.inner.session_id, False, reason, detail)
        return [self._result]


@dataclass
class _Session:
    src: bytes
    channel: Channel
    peer_key: bytes
    init_body: bytes
    resp_frame: bytes
    expires: float
    offered: bool = False  # 안쪽 Receiver에게 프레임을 넘긴 적이 있음
    closing: bytes = b""  # 끝난 세션의 마지막 답: 같은 OFFER/TEXT가 다시 오면 이것만 다시 보낸다
    waiting_text: str = ""  # 처음 만난 상대의 글: 번호를 확인받을 때까지 보여 주지 않는다


class SecureReceiver:
    """받는 쪽: 키 교환에 답하고, 세션마다 채널을 두고, 안쪽 Receiver와 주고받는다."""

    def __init__(
        self, receiver: Receiver, identity: Identity, peers: PeerStore, name: str = "",
        accepts_text: bool = False,
    ) -> None:
        self.name = name  # 상대 찾기(HELLO)에 답할 때 알려 주는 이름
        self.accepts_text = accepts_text  # 글을 화면에 보여 줄 수 있는가 (채팅 화면)
        self.inner = receiver
        self.identity = identity
        self.peers = peers
        self._sessions: dict[int, _Session] = {}

    @property
    def active(self):
        return self.inner.active

    def is_waiting(self, session_id: int) -> bool:
        """이 세션이 아직 사용자의 답을 기다리는가 (화면이 지난 질문을 지울 때 쓴다)."""
        s = self._sessions.get(session_id)
        if s and s.waiting_text and not s.closing:
            return True
        a = self.inner.active
        return bool(a and a.session_id == session_id and a.phase is Phase.ASKING)

    # ----- 사건 -----

    def next_timeout(self) -> float | None:
        times = [s.expires for s in self._sessions.values() if not s.offered or s.closing]
        inner = self.inner.next_timeout()
        if inner is not None:
            times.append(inner)
        return min(times) if times else None

    def handle_timeout(self, now: float) -> list[Action]:
        out = self._outgoing(self.inner.handle_timeout(now), now)
        self._cleanup(now)
        return out

    def handle_frame(self, src: bytes, payload: bytes, now: float) -> list[Action]:
        self._cleanup(now)
        try:
            h, body = decode(payload)
            if h.msg_type is MsgType.HELLO:
                return [Send(src, hello_ack(h.session_id, self.name))]
            if h.msg_type is MsgType.KEY_INIT:
                return self._on_key_init(src, h.session_id, body, now)
            session = self._sessions.get(h.session_id)
            if session is None or session.src != src:
                return []
            h, plain = _unlock(session.channel, payload)
        except DiscardFrame as e:
            return [Log(f"[B] 버림: {e}")]
        if session.closing:
            again = h.msg_type in (MsgType.OFFER, MsgType.TEXT, MsgType.READ)
            return [Send(src, session.closing)] if again else []
        if h.msg_type is MsgType.READ and not session.offered:
            return self._on_read(session, h.session_id, decode(plain)[1], now)
        if h.msg_type is MsgType.TEXT and not session.offered:
            return self._on_text(session, h.session_id, decode(plain)[1], now)
        if not session.offered and h.msg_type is not MsgType.OFFER:
            if h.msg_type is MsgType.CANCEL:
                del self._sessions[h.session_id]
            return []
        session.offered = True
        out = self._outgoing(self.inner.handle_frame(src, plain, now), now)
        self._cleanup(now)
        return out

    def answer(self, session_id: int, accept: bool, now: float) -> list[Action]:
        session = self._sessions.get(session_id)
        if session and session.waiting_text and not session.closing:
            if not accept:
                return [self._close(session, session_id, MsgType.REJECT, encode_reason(Reason.USER), now)]
            self.peers.trust(session.src, session.peer_key)
            return self._deliver(session, session_id, now)
        a = self.inner.active
        if accept and session and a and a.session_id == session_id:
            self.peers.trust(session.src, session.peer_key)  # 수락 = 번호도 확인함
        out = self._outgoing(self.inner.answer(session_id, accept, now), now)
        self._cleanup(now)
        return out

    def cancel(self, now: float) -> list[Action]:
        out = self._outgoing(self.inner.cancel(now), now)
        self._cleanup(now)
        return out

    # ----- 내부 -----

    def _on_key_init(self, src: bytes, session_id: int, body: bytes, now: float) -> list[Action]:
        session = self._sessions.get(session_id)
        if session:  # 다시 온 KEY_INIT: 처음 만든 응답을 그대로
            same = session.src == src and session.init_body == body
            return [Send(src, session.resp_frame)] if same else []
        # 글은 파일을 받는 중에도 받을 수 있어야 한다 (파일 요청은 안에서 "바쁨"으로 거절됨)
        if self.inner.active and not self.accepts_text:
            busy = encode(Header(MsgType.REJECT, session_id), encode_reason(Reason.BUSY))
            return [Send(src, busy)]
        resp_body, peer_key, channel = respond(self.identity, session_id, body)
        frame = encode(Header(MsgType.KEY_RESP, session_id), resp_body)
        waiting = [sid for sid, s in self._sessions.items() if not s.offered and not s.closing]
        for sid in waiting[: max(0, len(waiting) - MAX_PENDING + 1)]:  # 오래된 것부터 버림
            del self._sessions[sid]
        self._sessions[session_id] = _Session(src, channel, peer_key, body, frame, now + PENDING_TIME)
        out: list[Action] = [Send(src, frame)]
        known = self.peers.peer_key(src)
        if known != peer_key:  # 상대(A)가 비교할 수 있게 지금 바로 보여 준다
            title = "경고: 전에 확인한 상대의 키가 바뀌었습니다" if known else "처음 만난 상대가 연결 중입니다"
            lines = safety_lines(self.identity.public, peer_key)
            out.append(Log("\n".join([f"[받기] {title}. 번호:", *(f"    {x}" for x in lines)])))
        return out

    def _on_text(self, session: _Session, session_id: int, body: bytes, now: float) -> list[Action]:
        if session.waiting_text:
            return []  # 번호 확인을 기다리는 중에 다시 온 글
        if not self.accepts_text:
            return [self._close(session, session_id, MsgType.REJECT, encode_reason(Reason.OTHER), now)]
        text = body.decode("utf-8", "replace")
        if not text:
            return []
        session.waiting_text = text
        known = self.peers.peer_key(session.src)
        if known == session.peer_key:
            return self._deliver(session, session_id, now)
        session.expires = now + PENDING_TIME
        lines = tuple(safety_lines(self.identity.public, session.peer_key))
        return [AskTrust(session_id, session.src, lines, known is not None)]

    def _deliver(self, session: _Session, session_id: int, now: float) -> list[Action]:
        ack = self._close(session, session_id, MsgType.TEXT_ACK, b"", now)
        return [GotText(session.src, session.waiting_text, session_id), ack]

    def _on_read(self, session: _Session, session_id: int, body: bytes, now: float) -> list[Action]:
        ids = read_ids(body)
        # 확인한 적 없는 상대의 알림은 조용히 무시한다 (이것 때문에 번호를 묻지 않는다)
        if not self.accepts_text or not ids or self.peers.peer_key(session.src) != session.peer_key:
            return []
        return [GotRead(session.src, ids), self._close(session, session_id, MsgType.TEXT_ACK, b"", now)]

    def _close(self, session: _Session, session_id: int, t: MsgType, body: bytes, now: float) -> Send:
        """마지막 답을 보내고, 잠시 동안은 같은 질문에 같은 답을 다시 보낸다."""
        session.closing = session.channel.seal(Header(t, session_id), body)
        session.expires = now + CLOSING_TIME
        return Send(session.src, session.closing)

    def _outgoing(self, actions: list[Action], now: float) -> list[Action]:
        out: list[Action] = []
        for act in actions:
            if isinstance(act, AskUser):
                out.append(self._with_trust(act))
                continue
            if not isinstance(act, Send):
                out.append(act)
                continue
            h, body = decode(act.payload)
            session = self._sessions.get(h.session_id)
            if session is None:
                continue
            try:
                locked = _lock(session.channel, act)
            except NonceReuse as e:
                out.append(Log(f"[B] 보내지 않음: {e}"))
                continue
            active = self.inner.active
            if (h.msg_type is MsgType.REJECT and decode_reason(body) == Reason.BUSY
                    and (not active or active.session_id != h.session_id)):
                session.closing = locked.payload
                session.expires = now + CLOSING_TIME
            out.append(locked)
        return out

    def _with_trust(self, ask: AskUser) -> AskUser:
        session = self._sessions[ask.session_id]
        known = self.peers.peer_key(session.src)
        if known == session.peer_key:
            return ask
        lines = tuple(safety_lines(self.identity.public, session.peer_key))
        return replace(ask, safety=lines, key_changed=known is not None)

    def _cleanup(self, now: float) -> None:
        """끝난 세션의 키를 버린다."""
        for sid, s in list(self._sessions.items()):
            if s.closing or not s.offered:
                if now >= s.expires:
                    del self._sessions[sid]
            elif not self.inner.knows(sid):
                del self._sessions[sid]
