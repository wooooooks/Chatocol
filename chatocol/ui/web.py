"""예쁜 메신저 창 (pywebview). 화면은 chat_window.html, 대화 처리는 WindowChat.

웹 서버를 열지 않는다. 화면의 버튼은 Api의 메서드를 직접 부르고,
파이썬은 evaluate_js로 화면에 일어난 일을 알려 준다.
"""
from __future__ import annotations

import json
import os
import subprocess
import threading
import time
from pathlib import Path

import webview

from chatocol.core.actions import AskUser
from chatocol.core.discovery import clean_name_text
from chatocol.core.receiver import Phase

from .cli import size_text
from .notify import alert, own_taskbar_group, set_icon
from .window import WindowChat

PAGE = Path(__file__).with_name("chat_window.html")
ICON = Path(__file__).with_name("chatocol.ico")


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
        "hidden": len(chat.hidden),
    }


def saved_message(m: dict) -> dict:
    """기록의 한 줄을 화면 모양으로. 파일은 정보가 JSON으로 들어 있다."""
    if m["kind"] not in ("myfile", "theirfile"):
        if m["state"] in ("ok", "unread") and m["detail"].isdigit():
            return {**m, "sid": int(m["detail"])}
        return m
    try:
        info = json.loads(m["text"])
        name = info["name"]
    except (ValueError, KeyError, TypeError):
        return {**m, "kind": "note"}
    return {**m, "kind": "mine" if m["kind"] == "myfile" else "theirs", "file": info, "text": name}


def to_js(event: tuple) -> dict | None:
    """WindowChat이 큐에 넣은 일을 화면이 알아듣는 모양으로."""
    kind = event[0]
    if kind == "text":
        return {"type": "text", "peer": event[1].hex(), "text": event[2], "sid": event[3]}
    if kind == "read":
        return {"type": "read", "ids": list(event[2])}
    if kind == "mine":
        return {"type": "mine", "peer": event[1].hex(), "text": event[2], "ref": event[3], "state": event[4]}
    if kind == "sending":
        return {"type": "sending", "ref": event[1]}
    if kind == "sent":
        return {"type": "sent", "ok": event[1], "detail": event[2], "ref": event[3],
                "sid": event[4] if len(event) > 4 else 0}
    if kind == "file":
        _, peer, mine, info, ref, state, detail = event
        return {"type": "file", "peer": peer.hex(), "mine": mine, "file": info, "ref": ref,
                "state": state, "detail": detail}
    if kind == "note":
        return {"type": "note", "text": event[1].strip("()")}
    if kind == "folder":
        return {"type": "folder", "path": event[1]}
    if kind == "presence":
        return {"type": kind, "peer": event[1].hex(), "text": event[2]}
    if kind == "restore":
        return {"type": "restore", "text": event[1]}
    return None


class Api:
    """화면에서 부르는 것들. 이름이 _로 시작하는 것은 화면에 보이지 않는다."""

    def __init__(self, chat: WindowChat, my_name: str, settings=None, packets=None, history=None) -> None:
        self._chat = chat
        self._history = history
        self._rows: dict[int, int] = {}  # 전달 결과를 기다리는 메시지 번호 → 기록 번호
        self._saved_names: dict[str, str] = {}
        self._packets = packets
        self._settings = settings
        self._name = my_name
        self._commands: list = []
        self._lock = threading.Lock()
        self._ready = threading.Event()
        self._stop = threading.Event()
        self._window = None
        self._alert = alert
        self._sound = settings.sound() if settings else True
        self._receipts = settings.read_receipts() if settings else True
        self._asked: int | None = None  # 이미 알린 질문

    def _notify(self, raw_events: list[tuple], state: dict | None) -> None:
        """새 글이나 새 질문(파일 받을까요?)이 왔으면 알린다."""
        news = any(e[0] == "text" for e in raw_events)
        if state:
            question = state["question"]
            asked = question["id"] if question else None
            news |= asked is not None and asked != self._asked
            self._asked = asked
        if news:
            self._alert(f"Chatocol - {self._name}", self._sound)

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

    def set_name(self, name):
        """내 이름을 바꾸고, 실제로 쓰게 된 이름을 돌려준다."""
        name = clean_name_text(str(name))
        if name and name != self._name:
            self._name = name
            self._do(lambda: self._chat.rename(name))
            if self._settings:
                self._settings.set_name(name)
            self._window.set_title(f"Chatocol - {name}")
        return self._name

    def set_connection(self, mode):
        if mode not in ("auto", "direct", "udp"):
            return
        if self._settings:
            self._settings.set_connection(mode)
        self._do(lambda: setattr(self._chat.transport, "mode", mode))

    def set_receipts(self, on):
        self._receipts = bool(on)
        if self._settings:
            self._settings.set_read_receipts(self._receipts)

    def mark_read(self, peer, session_ids):
        """화면에서 내가 본 글들."""
        ids = [int(n) for n in session_ids]
        if self._history:
            self._history.seen_by_me(str(peer), ids)
        if self._receipts:
            self._do(lambda: self._chat.mark_read(bytes.fromhex(peer), ids))

    def set_sound(self, on):
        self._sound = bool(on)
        if self._settings:
            self._settings.set_sound(self._sound)

    def set_theme(self, theme):
        if self._settings:
            self._settings.set_theme(str(theme))

    def pick_folder(self):
        chosen = self._window.create_file_dialog(webview.FileDialog.FOLDER)
        if chosen:
            path = os.path.normpath(chosen if isinstance(chosen, str) else chosen[0])
            self._do(lambda: self._change_folder(path))

    def _change_folder(self, path: str) -> None:
        if not self._chat.set_recv_dir(path):
            self._chat.events.put(("note", "(파일을 받는 중에는 폴더를 바꿀 수 없어요)"))
            return
        if self._settings:
            self._settings.set_recv_dir(path)
        self._chat.events.put(("folder", path))

    def clear_history(self, peer):
        if self._history:
            self._history.clear(str(peer))
        self._do(lambda: self._chat.drop_later(bytes.fromhex(peer)))

    def show_file(self, path):
        """파일이 있는 폴더를 열고 그 파일을 골라 준다. 받은 파일을 바로 실행하지는 않는다."""
        path = os.path.normpath(str(path))
        if os.path.isfile(path):
            subprocess.Popen(["explorer", "/select,", path])
        else:
            self._do(lambda: self._chat.events.put(("note", "(파일을 찾을 수 없어요. 옮겼거나 지운 것 같아요)")))

    def _dropped(self, event) -> None:
        """창에 끌어다 놓은 파일들을 지금 상대에게 보낸다."""
        for item in event.get("dataTransfer", {}).get("files", []):
            path = item.get("pywebviewFullPath")
            if path:
                path = os.path.normpath(path)
                self._do(lambda p=path: self._chat.send_file(p))

    def leave(self, peer):
        self._do(lambda: self._chat.leave(bytes.fromhex(peer)))

    def show_hidden(self):
        self._do(self._chat.unhide_all)

    def open_folder(self):
        os.makedirs(self._chat.recv_dir, exist_ok=True)
        os.startfile(os.path.abspath(self._chat.recv_dir))

    # ----- 패킷 분석 -----

    def packets_start(self):
        return self._packets.start() if self._packets else "이 창에서는 쓸 수 없어요"

    def packets_rows(self, after, hide_data, hide_hello):
        return self._packets.rows(int(after), bool(hide_data), bool(hide_hello))

    def packets_detail(self, number):
        return self._packets.detail(int(number))

    def packets_flow(self, number):
        return self._packets.flow(int(number))

    def packets_toggle(self):
        return self._packets.toggle()

    def packets_clear(self):
        self._packets.clear()

    def packets_save(self):
        """저장할 곳을 물어 .pcap으로 저장하고, 화면에 보여 줄 말을 돌려준다."""
        if not self._packets.count():
            return "저장할 프레임이 없어요"
        chosen = self._window.create_file_dialog(
            webview.FileDialog.SAVE, save_filename=time.strftime("chatocol_%Y%m%d_%H%M%S.pcap"))
        if not chosen:
            return ""
        path = chosen if isinstance(chosen, str) else chosen[0]
        try:
            return f"{self._packets.save(path):,}개를 저장했어요"
        except OSError as e:
            return f"저장 실패: {e}"

    # ----- 대화 기록 -----

    def _load_history(self) -> dict:
        """기록을 읽어 지난 상대를 목록에 올리고, 화면에 보낼 모양으로 돌려준다."""
        saved = self._history.load() if self._history else []
        if self._history:
            self._chat.hidden = {bytes.fromhex(peer) for peer in self._history.hidden()}
            saved = [s for s in saved if bytes.fromhex(s[0]) not in self._chat.hidden]
        self._chat.restore([(bytes.fromhex(peer), name) for peer, name, _ in saved])
        self._saved_names = {peer: name for peer, name, _ in saved}
        logs = {}
        for peer, _, messages in saved:
            logs[peer] = [saved_message(m) for m in messages]
            for m in logs[peer]:
                if m["state"] == "waiting":  # 지난번에 못 보낸 글은 이어서 기다린다
                    m["ref"] = -m["id"]
                    self._rows[m["ref"]] = m["id"]
                    self._chat.hold(bytes.fromhex(peer), m["text"], m["ref"])
        return {"type": "history", "logs": logs}

    def _record(self, event: tuple) -> None:
        if not self._history:
            return
        kind, now = event[0], int(time.time() * 1000)
        if kind == "text":
            row = self._save(event[1], "theirs", event[2], now)
            if row is not None:
                self._history.set_state(row, "unread", str(event[3]))
        elif kind == "read":
            self._history.read_by_peer(event[2])
        elif kind == "mine":
            self._remember_row(event[3], self._save(event[1], "mine", event[2], now, event[4]))
        elif kind == "sending" and event[1] in self._rows:
            self._history.set_state(self._rows[event[1]], "sending", "")
        elif kind == "sent" and event[3] in self._rows:
            number = event[4] if len(event) > 4 else 0  # 글이면 번호가 있다 (읽음 표시용)
            detail = str(number) if event[1] and number else event[2]
            self._history.set_state(self._rows.pop(event[3]), "ok" if event[1] else "bad", detail)
        elif kind == "file":
            _, peer, mine, info, ref, state, detail = event
            row = self._save(peer, "myfile" if mine else "theirfile",
                             json.dumps(info, ensure_ascii=False), now, state)
            if mine:
                self._remember_row(ref, row)
            elif row is not None and detail:
                self._history.set_state(row, state, detail)
        elif kind == "left":
            self._history.clear(event[1].hex())
            self._history.hide(event[1].hex())
        elif kind == "unhide":
            self._history.unhide(event[1].hex())

    def _remember_row(self, ref: int, row) -> None:
        if row is not None:
            self._rows[ref] = row

    def _save(self, mac: bytes, kind: str, text: str, at: int, state: str = ""):
        peer, name = mac.hex(), self._chat.names.get(mac, "")
        if name and self._saved_names.get(peer) != name:
            self._saved_names[peer] = name
            self._history.remember(peer, name)
        return self._history.add(peer, kind, text, at, state)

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
            hello = {"type": "hello", "name": self._name, "theme": theme, "sound": self._sound,
                     "receipts": self._receipts,
                     "connection": self._settings.connection() if self._settings else "auto",
                     "direct": getattr(self._chat.transport, "has_direct", True),
                     "folder": os.path.abspath(chat.recv_dir)}
            self._push([hello, self._load_history()])
            while not self._stop.is_set():
                with self._lock:
                    commands, self._commands = self._commands, []
                for command in commands:
                    command()
                chat.step()
                if self._packets:
                    self._packets.pump()
                out, arrived, changed = [], [], None
                while not chat.events.empty():
                    raw = chat.events.get()
                    arrived.append(raw)
                    self._record(raw)
                    event = to_js(raw)
                    if event:
                        out.append(event)
                if out or time.monotonic() - last_check > 0.2:
                    last_check = time.monotonic()
                    state = state_event(chat)
                    if state != last_state:
                        last_state = changed = state
                        out.insert(0, state)
                self._notify(arrived, changed)
                if out:
                    self._push(out)
        except Exception as e:  # 뒤에서 조용히 멈추지 않고 알려 준다
            if not self._stop.is_set():
                self._push([{"type": "crash", "text": f"{type(e).__name__}: {e}"}])
            return
        for sender in chat._senders():
            chat._apply(sender.cancel(chat.clock()), from_sender=True)
        chat._apply(chat.receiver.cancel(chat.clock()))


def create(chat: WindowChat, my_name: str, settings=None, packets=None,
           history=None) -> tuple[Api, threading.Thread]:
    """창과 대화 스레드를 만든다. webview.start()를 부르면 창이 뜬다."""
    api = Api(chat, my_name, settings, packets, history)
    own_taskbar_group()
    api._window = webview.create_window(
        f"Chatocol - {my_name}", html=PAGE.read_text(encoding="utf-8"), js_api=api,
        width=860, height=640, min_size=(620, 460),
        background_color="#000000" if settings and settings.theme() == "dark" else "#ffffff",
    )
    api._window.events.closing += lambda: api._stop.set()
    api._window.events.loaded += lambda: _accept_drops(api)
    api._window.events.shown += lambda: set_icon(f"Chatocol - {api._name}", str(ICON))
    return api, threading.Thread(target=api._work, daemon=True)


def _accept_drops(api: Api) -> None:
    from webview.dom import DOMEventHandler

    api._window.dom.document.events.drop += DOMEventHandler(api._dropped, True, True)


def run_web(chat: WindowChat, my_name: str, settings=None, packets=None, history=None) -> int:
    api, worker = create(chat, my_name, settings, packets, history)
    worker.start()
    webview.start()
    api._stop.set()
    worker.join(timeout=3)
    return 0
