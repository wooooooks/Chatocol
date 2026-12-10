"""예쁜 메신저 창 (pywebview). 화면은 chat_window.html, 대화 처리는 WindowChat.

웹 서버를 열지 않는다. 화면의 버튼은 Api의 메서드를 직접 부르고,
파이썬은 evaluate_js로 화면에 일어난 일을 알려 준다.
"""
from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path

import webview

from chatocol.core.actions import AskUser
from chatocol.core.receiver import Phase

from .cli import size_text
from .window import WindowChat

PAGE = Path(__file__).with_name("chat_window.html")


def question_data(act, name_of) -> dict | None:
    if act is None:
        return None
    if isinstance(act, AskUser):
        title = f"{name_of(act.src)} 님이 파일을 보냅니다\n{act.name}  ({size_text(act.file_size)})"
        yes, no = "받기", "거절"
    else:
        title, yes, no = "처음 만난 상대예요", "번호가 같아요", "달라요"
    if act.key_changed:
        title = "⚠ 전에 확인한 상대의 키가 바뀌었어요. 다른 사람일 수 있어요!\n" + title
    return {"id": act.session_id, "title": title, "safety": list(act.safety),
            "warn": act.key_changed, "yes": yes, "no": no}


def progress_data(chat: WindowChat) -> list[dict]:
    items = []
    s = chat.file_sending
    if s and s.acked_chunks:
        items.append({"label": f"보내는 중  {chat.file_name}",
                      "percent": s.acked_chunks * 100 // s.offer.chunk_count})
    a = chat.receiver.active
    if a and a.phase is Phase.RECEIVING and a.offer.chunk_count:
        items.append({"label": f"받는 중  {a.name}", "percent": a.expected * 100 // a.offer.chunk_count})
    return items


def state_event(chat: WindowChat) -> dict:
    target, people, question, _ = chat.state()
    return {
        "type": "state",
        "target": target.hex() if target else "",
        "people": [{"id": mac.hex(), "name": name, "online": online} for name, mac, online in people],
        "question": question_data(question, chat.name_of),
        "progress": progress_data(chat),
    }


def to_js(event: tuple) -> dict | None:
    """WindowChat이 큐에 넣은 일을 화면이 알아듣는 모양으로."""
    kind = event[0]
    if kind == "text":
        return {"type": "text", "peer": event[1].hex(), "text": event[2]}
    if kind == "mine":
        return {"type": "mine", "peer": event[1].hex(), "text": event[2]}
    if kind == "sent":
        return {"type": "sent", "ok": event[1], "detail": event[2]}
    if kind == "note":
        return {"type": "note", "text": event[1].strip("()")}
    if kind == "restore":
        return {"type": "restore", "text": event[1]}
    return None


class Api:
    """화면에서 부르는 것들. 이름이 _로 시작하는 것은 화면에 보이지 않는다."""

    def __init__(self, chat: WindowChat, my_name: str, settings=None) -> None:
        self._chat = chat
        self._settings = settings
        self._name = my_name
        self._commands: list = []
        self._lock = threading.Lock()
        self._ready = threading.Event()
        self._stop = threading.Event()
        self._window = None

    def _do(self, command) -> None:
        with self._lock:
            self._commands.append(command)

    def ready(self):
        self._ready.set()

    def send(self, text):
        self._do(lambda: self._chat.say(str(text)))

    def select(self, peer):
        self._do(lambda: self._chat.select(bytes.fromhex(peer)))

    def answer(self, session_id, yes):
        self._do(lambda: self._chat.answer(int(session_id), bool(yes)))

    def pick_file(self):
        chosen = self._window.create_file_dialog(webview.FileDialog.OPEN)
        if chosen:
            path = os.path.normpath(chosen[0])
            self._do(lambda: self._chat.send_file(path))

    def set_theme(self, theme):
        if self._settings:
            self._settings.set_theme(str(theme))

    def open_folder(self):
        os.makedirs(self._chat.recv_dir, exist_ok=True)
        os.startfile(os.path.abspath(self._chat.recv_dir))

    # ----- 대화 스레드 -----

    def _push(self, events: list[dict]) -> None:
        self._window.evaluate_js(f"window.chatocol.receive({json.dumps(events)})")

    def _work(self) -> None:
        while not self._ready.wait(0.1):
            if self._stop.is_set():
                return
        chat = self._chat
        last_check, last_state = 0.0, None
        try:
            theme = self._settings.theme() if self._settings else "auto"
            self._push([{"type": "hello", "name": self._name, "theme": theme}])
            while not self._stop.is_set():
                with self._lock:
                    commands, self._commands = self._commands, []
                for command in commands:
                    command()
                chat.step()
                out = []
                while not chat.events.empty():
                    event = to_js(chat.events.get())
                    if event:
                        out.append(event)
                if out or time.monotonic() - last_check > 0.2:
                    last_check = time.monotonic()
                    state = state_event(chat)
                    if state != last_state:
                        last_state = state
                        out.insert(0, state)
                if out:
                    self._push(out)
        except Exception as e:  # 뒤에서 조용히 멈추지 않고 알려 준다
            if not self._stop.is_set():
                self._push([{"type": "crash", "text": f"{type(e).__name__}: {e}"}])
            return
        for sender in chat._senders():
            chat._apply(sender.cancel(chat.clock()), from_sender=True)
        chat._apply(chat.receiver.cancel(chat.clock()))


def create(chat: WindowChat, my_name: str, settings=None) -> tuple[Api, threading.Thread]:
    """창과 대화 스레드를 만든다. webview.start()를 부르면 창이 뜬다."""
    api = Api(chat, my_name, settings)
    api._window = webview.create_window(
        f"Chatocol - {my_name}", html=PAGE.read_text(encoding="utf-8"), js_api=api,
        width=860, height=640, min_size=(620, 460),
        background_color="#000000" if settings and settings.theme() == "dark" else "#ffffff",
    )
    api._window.events.closing += lambda: api._stop.set()
    return api, threading.Thread(target=api._work, daemon=True)


def run_web(chat: WindowChat, my_name: str, settings=None) -> int:
    api, worker = create(chat, my_name, settings)
    worker.start()
    webview.start()
    api._stop.set()
    worker.join(timeout=3)
    return 0
