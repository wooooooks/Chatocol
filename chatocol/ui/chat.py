"""까만 창에서 하는 채팅 (메신저 1단계).

한 루프가 받기(SecureReceiver)와 보내기(글 한 건씩)를 같이 돌린다.
운반 계층·저장소·키는 main.py가 만들어 넘겨준다.
"""
from __future__ import annotations

import os
import queue
import secrets
import sys
import threading
import time
from collections import deque
from typing import Callable, Optional

from chatocol.core.actions import Action, AskTrust, AskUser, Finished, GotText, Log, Send
from chatocol.core.crypto import Identity
from chatocol.core.discovery import hello, read_hello_ack
from chatocol.core.header import DiscardFrame, MsgType, decode
from chatocol.core.ports import FileStore, PeerStore, Transport
from chatocol.core.receiver import Receiver
from chatocol.core.secure import SecureReceiver, SecureSender
from chatocol.core.text import MAX_TEXT_BYTES, TextSender

from .cli import YES, _print_safety, mac_text, reason_text, size_text
from .runner import find_peers

# 한글 자판 상태에서 y, n을 누르면 ㅛ, ㅜ가 된다
CHAT_YES = YES | {"ㅛ"}
CHAT_NO = {"n", "no", "ㅜ", "ㄴㄴ", "아니", "아니오"}
NAME_RETRY = 1.0
NAME_TRIES = 10


class Chat:
    def __init__(
        self, transport: Transport, store: FileStore, recv_dir: str, identity: Identity, peers: PeerStore,
        name: str, *, show: Callable[[str], None] = print, clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.transport, self.recv_dir = transport, recv_dir
        self.identity, self.peers = identity, peers
        self.show, self.clock = show, clock
        self.receiver = SecureReceiver(
            Receiver(store, transport.max_payload), identity, peers, name=name, accepts_text=True
        )
        self.names: dict[bytes, str] = {}
        self.target: Optional[bytes] = None
        self.found: list[bytes] = []
        self.outbox: deque[tuple[bytes, str]] = deque()  # 보낼 (상대, 글)
        self.sending: Optional[SecureSender] = None
        self.sending_text = ""
        self.questions: deque[tuple[str, object]] = deque()  # ("in"|"out", AskUser/AskTrust)
        # 이름을 아직 모르는 상대 → [남은 횟수, 다음에 물어볼 시각]
        self._asking_name: dict[bytes, list] = {}
        self._name_session = secrets.randbits(32)

    def name_of(self, mac: bytes) -> str:
        return self.names.get(mac) or mac_text(mac)[-5:]

    # ----- 사용자 입력 -----

    def type(self, line: str) -> None:
        """사용자가 한 줄을 입력함."""
        command = line.strip()
        if self.questions:
            word = command.lower()
            if word in CHAT_YES or word in CHAT_NO:
                self._answer(word in CHAT_YES)
                return
            if not command:
                return
            self.show("(위 질문에는 y 또는 n 으로 답해 주세요. 방금 친 글은 메시지로 보냅니다)")
        if command == "/찾기" or command == "/who":
            self.search()
        elif command.startswith("/") and command[1:].isdigit():
            self._pick(int(command[1:]))
        elif command:
            if len(line.encode("utf-8")) > MAX_TEXT_BYTES:
                self.show("(글이 너무 깁니다. 나눠서 보내 주세요)")
                return
            if self.target is None:
                self.search()
            if self.target is None:
                self.show("(보낼 상대가 없습니다. 상대가 채팅을 켠 뒤 /찾기)")
                return
            self.outbox.append((self.target, line.rstrip("\r\n")))

    def search(self) -> None:
        self.show("(상대를 찾는 중...)")
        found = find_peers(self.transport)
        self.names.update(dict(found))
        self.found = [mac for mac, _ in found]
        if not found:
            self.show("(켜져 있는 상대가 없습니다)")
        elif len(found) == 1:
            self._pick(1)
        else:
            for i, mac in enumerate(self.found, 1):
                self.show(f"  /{i}  {self.name_of(mac)}")
            self.show("(누구와 이야기할지 /번호 를 입력하세요)")

    def _pick(self, number: int) -> None:
        if 1 <= number <= len(self.found):
            self.target = self.found[number - 1]
            self.show(f"→ 이제 {self.name_of(self.target)} 에게 보냅니다.")

    def _answer(self, yes: bool) -> None:
        side, ask = self.questions.popleft()
        if side == "out":
            if self.sending:
                self._apply(self.sending.answer_trust(yes, self.clock()))
        else:
            self._apply(self.receiver.answer(ask.session_id, yes, self.clock()))

    # ----- 한 바퀴 -----

    def step(self, wait: float = 0.05) -> None:
        now = self.clock()
        if self.sending is None and self.outbox:
            dst, text = self.outbox.popleft()
            self.sending_text = text
            self.sending = SecureSender(TextSender(text, dst, secrets.randbits(32)), self.identity, self.peers)
            self._apply(self.sending.start(now))

        self._ask_names(now)
        got = self.transport.recv(wait)
        now = self.clock()
        if got:
            src, payload = got
            self._notice(src, payload)
            if self.sending and self._for_sender(src, payload):
                self._apply(self.sending.handle_frame(src, payload, now), from_sender=True)
            else:
                self._apply(self.receiver.handle_frame(src, payload, now))
        for machine, from_sender in ((self.sending, True), (self.receiver, False)):
            if machine is not None:
                deadline = machine.next_timeout()
                if deadline is not None and now >= deadline:
                    self._apply(machine.handle_timeout(now), from_sender=from_sender)
        if self.sending and self.sending.result is not None:
            result = self.sending.result
            if result.ok:
                self.show("  ✓ 전달됨")
            else:
                self.show(f"  (전달 실패: {result.detail}) {self.sending_text}")
            self.questions = deque(q for q in self.questions if q[0] != "out")
            self.sending = None
        self._drop_old_questions()

    def _drop_old_questions(self) -> None:
        """시간이 지나 끝난 질문은 지운다 (남아 있으면 다음에 친 y를 가져간다)."""
        alive = deque(
            q for q in self.questions if q[0] == "out" or self.receiver.is_waiting(q[1].session_id)
        )
        if len(alive) != len(self.questions):
            self.questions = alive
            self.show("(답하는 시간이 지났습니다)")

    def _notice(self, src: bytes, payload: bytes) -> None:
        """상대 찾기 메시지를 보고, 나중에 켠 상대와도 바로 이어지게 한다."""
        try:
            h, _ = decode(payload)
        except DiscardFrame:
            return
        if h.msg_type is MsgType.HELLO and self.target is None:
            self.target = src
            self.show(f"→ 상대가 들어왔습니다. 이제 {self.name_of(src)} 에게 보냅니다.")
            self._want_name(src)
        name = read_hello_ack(payload, self._name_session)
        if name is not None and self._asking_name.pop(src, None):
            self.names[src] = name
            self.show(f"({mac_text(src)[-5:]} 의 이름: {name})")

    def _want_name(self, mac: bytes) -> None:
        if mac not in self.names:
            self._asking_name.setdefault(mac, [NAME_TRIES, 0.0])

    def _ask_names(self, now: float) -> None:
        # 상대가 아직 찾기 중이면 놓칠 수 있어서 몇 번 묻는다
        for mac, state in list(self._asking_name.items()):
            if now >= state[1]:
                self.transport.send(mac, hello(self._name_session))
                state[0] -= 1
                state[1] = now + NAME_RETRY
                if state[0] <= 0:
                    del self._asking_name[mac]

    def _for_sender(self, src: bytes, payload: bytes) -> bool:
        assert self.sending is not None
        try:
            session_id = decode(payload)[0].session_id
        except DiscardFrame:
            return False
        return src == self.sending.inner.dst and session_id == self.sending.inner.session_id

    def _apply(self, actions: list[Action], from_sender: bool = False) -> None:
        for act in actions:
            if isinstance(act, Send):
                self.transport.send(act.dst, act.payload)
            elif isinstance(act, GotText):
                if self.target is None:
                    self.target = act.src
                    self.show(f"→ 이제 {self.name_of(act.src)} 에게 답장합니다.")
                self._want_name(act.src)
                self.show(f"[{time.strftime('%H:%M')}] {self.name_of(act.src)}: {printable(act.text)}")
            elif isinstance(act, AskTrust):
                side = "out" if self.sending and act.session_id == self.sending.inner.session_id else "in"
                self.questions.append((side, act))
                _print_safety(act.safety, act.key_changed)
                self.show("번호가 같나요? [y/N]")
            elif isinstance(act, AskUser):
                self.questions.append(("in", act))
                self.show(f"{self.name_of(act.src)} 님이 파일을 보냅니다: {act.name} ({size_text(act.file_size)})")
                if act.safety:
                    _print_safety(act.safety, act.key_changed)
                self.show("받을까요? [y/N]")
            elif isinstance(act, Finished) and not from_sender:
                self.questions = deque(q for q in self.questions if q[1].session_id != act.session_id)
                if act.ok:
                    self.show(f"(파일 저장: {os.path.join(self.recv_dir, act.saved_name or '')})")
                else:
                    self.show(f"(파일 받기 실패: {act.detail} - {reason_text(act.reason)})")
            elif isinstance(act, Log):
                self.show(act.text)


def printable(text: str) -> str:
    """남이 보낸 글의 제어 문자를 지운다 (화면을 지우거나 속이지 못하게). 길이는 자르지 않는다."""
    return "".join(c if c.isprintable() else " " for c in text)


def run_chat(chat: Chat) -> int:
    lines: queue.Queue[Optional[str]] = queue.Queue()

    def read() -> None:
        for line in sys.stdin:
            lines.put(line)
        lines.put(None)

    chat.show("=== Chatocol 채팅 ===  글을 치고 엔터. /찾기 = 상대 다시 찾기, /끝 = 종료")
    chat.search()
    threading.Thread(target=read, daemon=True).start()
    try:
        while True:
            try:
                line = lines.get_nowait()
            except queue.Empty:
                pass
            else:
                if line is None or line.strip() in ("/끝", "/q"):
                    break
                chat.type(line)
            chat.step()
    except KeyboardInterrupt:
        pass
    chat._apply(chat.receiver.cancel(chat.clock()))
    return 0
