"""채팅. 대화를 처리하는 Chat 클래스와, 까만 창 화면(run_chat).

한 루프가 받기(SecureReceiver)와 보내기(글 한 건, 파일 한 건)를 같이 돌린다.
창 화면(window.py)은 on_... 메서드를 바꿔 끼워서 같은 Chat을 쓴다.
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

from chatocol.core.actions import Action, AskTrust, AskUser, Finished, GotRead, GotText, Log, Send
from chatocol.core.crypto import Identity
from chatocol.core.discovery import hello, read_hello_ack
from chatocol.core.filename import BadName, clean_name
from chatocol.core.header import DiscardFrame, MsgType, decode
from chatocol.core.ports import FileStore, PeerStore, Transport
from chatocol.core.receiver import Receiver
from chatocol.core.secure import SecureReceiver, SecureSender
from chatocol.core.sender import Sender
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
        self.transport, self.store, self.recv_dir = transport, store, recv_dir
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
        self.sent_session = 0  # 방금 끝난 글의 번호
        self.file_outbox: deque[tuple[bytes, str]] = deque()  # 보낼 (상대, 파일 경로)
        self.file_sending: Optional[SecureSender] = None
        self.file_name = ""
        self.file_peer: Optional[bytes] = None  # 지금 파일을 보내는 상대
        self._offers: dict[int, AskUser] = {}  # 받겠냐고 물어본 파일 (세션 → 질문)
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
        elif command.startswith("/파일 "):
            self.send_file(command[4:].strip().strip('"'))
        elif command.startswith("/") and command[1:].isdigit():
            self._pick(int(command[1:]))
        elif command:
            self.send_text(line.rstrip("\r\n"))

    def send_text(self, text: str) -> bool:
        """지금 상대에게 보낼 글을 줄에 세운다. 세웠으면 True."""
        if len(text.encode("utf-8")) > MAX_TEXT_BYTES:
            self.show("(글이 너무 깁니다. 나눠서 보내 주세요)")
            return False
        if not self._need_target():
            return False
        self.outbox.append((self.target, text))
        return True

    def send_file(self, path: str) -> bool:
        if not os.path.isfile(path):
            self.show(f"(파일이 없습니다: {path})")
            return False
        try:
            clean_name(os.path.basename(path))
        except BadName as e:
            self.show(f"(상대가 받을 수 없는 이름입니다: {e})")
            return False
        if not self._need_target():
            return False
        self.file_outbox.append((self.target, path))
        self.on_file_queued(self.target, path)
        return True

    def _need_target(self) -> bool:
        if self.target is None:
            self.search()
        if self.target is None:
            self.show("(보낼 상대가 없습니다. 상대가 채팅을 켠 뒤 다시 해 주세요)")
        return self.target is not None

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
            for sender in self._senders():
                if sender.inner.session_id == ask.session_id:
                    self._apply(sender.answer_trust(yes, self.clock()), from_sender=True)
        else:
            self._apply(self.receiver.answer(ask.session_id, yes, self.clock()))

    # ----- 한 바퀴 -----

    def _senders(self) -> list[SecureSender]:
        return [s for s in (self.sending, self.file_sending) if s is not None]

    def _start_next(self, now: float) -> None:
        if self.sending is None and self.outbox:
            dst, text = self.outbox.popleft()
            self.sending_text = text
            self.sending = SecureSender(TextSender(text, dst, secrets.randbits(32)), self.identity, self.peers)
            self._apply(self.sending.start(now), from_sender=True)
        if self.file_sending is None and self.file_outbox:
            dst, path = self.file_outbox.popleft()
            self.file_name = os.path.basename(path)
            self.file_peer = dst
            try:
                plain = Sender(self.store, path, self.file_name, dst, secrets.randbits(32),
                               self.transport.max_payload)
            except OSError as e:
                self.on_file_sent(self.file_name, False, f"파일을 읽을 수 없음: {e}")
                return
            self.file_sending = SecureSender(plain, self.identity, self.peers)
            self._apply(self.file_sending.start(now), from_sender=True)

    def step(self, wait: float = 0.05) -> None:
        now = self.clock()
        self._start_next(now)
        self._ask_names(now)
        got = self.transport.recv(wait)
        now = self.clock()
        if got:
            src, payload = got
            self._notice(src, payload)
            sender = next((s for s in self._senders() if self._for_sender(s, src, payload)), None)
            if sender:
                self._apply(sender.handle_frame(src, payload, now), from_sender=True)
            else:
                self._apply(self.receiver.handle_frame(src, payload, now))
        for machine in (*self._senders(), self.receiver):
            deadline = machine.next_timeout()
            if deadline is not None and now >= deadline:
                self._apply(machine.handle_timeout(now), from_sender=machine is not self.receiver)
        self._finish_sends()
        self._drop_old_questions()

    def _finish_sends(self) -> None:
        done = [s.inner.session_id for s in self._senders() if s.result is not None]
        if self.sending and self.sending.result is not None:
            self.sent_session = self.sending.inner.session_id
            result, self.sending = self.sending.result, None
            self.on_text_sent(self.sending_text, result.ok, result.detail)
        if self.file_sending and self.file_sending.result is not None:
            result, self.file_sending = self.file_sending.result, None
            detail = result.detail if result.ok else f"{result.detail} - {reason_text(result.reason)}"
            self.on_file_sent(self.file_name, result.ok, detail)
        if done:
            self.questions = deque(q for q in self.questions if q[1].session_id not in done)

    # ----- 화면에 알리기 (창 화면은 이 메서드들을 바꿔 끼운다) -----

    def on_read(self, src: bytes, session_ids: tuple[int, ...]) -> None:
        pass  # 까만 창에는 읽음 표시가 없다

    def on_text(self, src: bytes, text: str, session_id: int = 0) -> None:
        self.show(f"[{time.strftime('%H:%M')}] {self.name_of(src)}: {text}")

    def on_text_sent(self, text: str, ok: bool, detail: str) -> None:
        self.show("  ✓ 전달됨" if ok else f"  (전달 실패: {detail}) {text}")

    def on_file_queued(self, peer: bytes, path: str) -> None:
        self.show(f"(파일 보내기: {os.path.basename(path)} - 상대가 수락하면 시작합니다)")

    def on_file_sent(self, name: str, ok: bool, detail: str) -> None:
        self.show(f"(파일 전달됨: {name})" if ok else f"(파일 전달 실패: {name} - {detail})")

    def on_file_received(self, offer: Optional[AskUser], ok: bool, path: str, detail: str) -> None:
        """파일 받기가 끝남. offer는 받겠냐고 물어봤던 질문 (모르면 None)."""
        self.show(f"(파일 저장: {path})" if ok else f"(파일 받기 실패: {detail})")

    def on_question(self, act) -> None:
        if isinstance(act, AskUser):
            self.show(f"{self.name_of(act.src)} 님이 파일을 보냅니다: {act.name} ({size_text(act.file_size)})")
            if act.safety:
                _print_safety(act.safety, act.key_changed)
            self.show("받을까요? [y/N]")
        else:
            _print_safety(act.safety, act.key_changed)
            self.show("번호가 같나요? [y/N]")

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

    def _for_sender(self, sender: SecureSender, src: bytes, payload: bytes) -> bool:
        try:
            session_id = decode(payload)[0].session_id
        except DiscardFrame:
            return False
        return src == sender.inner.dst and session_id == sender.inner.session_id

    def _apply(self, actions: list[Action], from_sender: bool = False) -> None:
        for act in actions:
            if isinstance(act, Send):
                self.transport.send(act.dst, act.payload)
            elif isinstance(act, GotText):
                if self.target is None:
                    self.target = act.src
                    self.show(f"→ 이제 {self.name_of(act.src)} 에게 답장합니다.")
                self._want_name(act.src)
                self.on_text(act.src, printable(act.text), act.session_id)
            elif isinstance(act, GotRead):
                self.on_read(act.src, act.session_ids)
            elif isinstance(act, AskTrust):
                side = "out" if from_sender else "in"
                self.questions.append((side, act))
                self.on_question(act)
            elif isinstance(act, AskUser):
                self._offers[act.session_id] = act
                self.questions.append(("in", act))
                self.on_question(act)
            elif isinstance(act, Finished) and not from_sender:
                self.questions = deque(q for q in self.questions if q[1].session_id != act.session_id)
                offer = self._offers.pop(act.session_id, None)
                path = os.path.join(self.recv_dir, act.saved_name or "") if act.ok else ""
                self.on_file_received(offer, act.ok, path,
                                      "" if act.ok else f"{act.detail} - {reason_text(act.reason)}")
            elif isinstance(act, Log):
                # 해석 못 해 버린 프레임은 대화창에 쓰지 않는다 (패킷 분석에는 빨갛게 보인다)
                if not act.text.startswith(("[A] 버림", "[B] 버림")):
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

    chat.show("=== Chatocol 채팅 ===  글을 치고 엔터. /파일 경로, /찾기, /끝")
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
