"""메신저 창.

대화 처리(Chat)는 뒤쪽 스레드에서 돌고, 창은 앞에서 돈다.
  창 → 대화: commands 큐에 할 일을 넣는다
  대화 → 창: events 큐에 일어난 일을 넣는다
tkinter는 창 스레드에서만 건드린다.
"""
from __future__ import annotations

import os
import queue
import secrets
import threading
import time
import tkinter as tk
from collections import deque
from tkinter import filedialog, messagebox, ttk

from chatocol.core.actions import AskUser
from chatocol.core.discovery import BROADCAST, hello, read_hello_ack
from chatocol.core.header import DiscardFrame, MsgType, decode
from chatocol.core.receiver import Phase
from chatocol.core.secure import SecureSender
from chatocol.core.text import MAX_READ_IDS, MAX_TEXT_BYTES, ReadSender

from .chat import Chat
from .cli import size_text

PRESENCE_EVERY = 3.0  # "누구 있어?"를 묻는 간격
OFFLINE_AFTER = 10.0  # 이 시간 동안 소식이 없으면 목록에서 흐리게
NEVER = float("-inf")  # 기록에는 있지만 이번에 켠 뒤로 소식이 없는 상대
FONT = ("맑은 고딕", 10)


class WindowChat(Chat):
    """Chat이 알리는 것들을 events 큐로 보낸다. 누가 켜져 있는지도 계속 살핀다."""

    def __init__(self, *args, events: queue.Queue, **kwargs) -> None:
        self.events = events
        super().__init__(*args, show=self._note, **kwargs)
        self.last_seen: dict[bytes, float] = {}
        self.hidden: set[bytes] = set()  # 내가 채팅방을 나간 상대
        self._online: dict[bytes, bool] = {}  # 바뀌는 순간을 알려 주려고 직전 상태를 기억
        self._next_presence = 0.0
        # 화면의 메시지마다 번호(ref)를 붙여, 나중에 전달 결과를 그 메시지에 표시한다
        self._ref = 0
        self._text_refs: deque[int] = deque()  # 보내는 중인 글 (보내는 순서대로)
        self._file_refs: deque[int] = deque()  # 보내는 중인 파일
        self.later: dict[bytes, list[tuple[int, str]]] = {}  # 꺼진 상대에게 나중에 보낼 글
        self.reads: dict[bytes, list[int]] = {}  # 상대에게 알려 줄 "읽은 글 번호"
        self.read_sending: SecureSender | None = None  # 글과 따로 보내서 서로 안 막는다
        self._already_read: set[int] = set()  # 전달 확인보다 "읽었어"가 먼저 온 글

    def _new_ref(self) -> int:
        self._ref += 1
        return self._ref

    def _note(self, text: str) -> None:
        # 누가 들어왔는지와 이름은 왼쪽 목록에 보이므로 대화창에는 쓰지 않는다
        if not text.startswith("→") and "의 이름:" not in text:
            self.events.put(("note", text))

    def on_text(self, src, text, session_id=0):
        self.unhide(src)  # 나간 상대가 말을 걸면 다시 보인다
        self.events.put(("text", src, text, session_id))

    # ----- 읽음 표시 -----

    def on_read(self, src, session_ids):
        self._already_read.update(session_ids)
        self.events.put(("read", src, session_ids))

    def mark_read(self, mac: bytes, session_ids: list[int]) -> None:
        """내가 본 글. 상대가 켜져 있을 때 알려 준다."""
        self.reads.setdefault(mac, []).extend(session_ids)

    def _send_reads(self) -> None:
        if self.read_sending is not None:
            return
        mac = next((m for m in self.reads if m not in self.last_seen or self.online(m)), None)
        if mac is None:
            return
        ids = self.reads.pop(mac)
        if len(ids) > MAX_READ_IDS:
            self.reads[mac] = ids[MAX_READ_IDS:]
        sender = ReadSender(ids[:MAX_READ_IDS], mac, secrets.randbits(32))
        self.read_sending = SecureSender(sender, self.identity, self.peers)
        self._apply(self.read_sending.start(self.clock()), from_sender=True)

    def _senders(self):
        return super()._senders() + ([self.read_sending] if self.read_sending else [])

    def _finish_sends(self):
        super()._finish_sends()
        if self.read_sending and self.read_sending.result is not None:
            self.read_sending = None  # 못 보냈어도 조용히 넘어간다

    def on_text_sent(self, text, ok, detail):
        ref = self._text_refs.popleft() if self._text_refs else 0
        self.events.put(("sent", ok, detail, ref, self.sent_session))
        if self.sent_session in self._already_read:
            self.events.put(("read", None, (self.sent_session,)))

    # 파일 알림: ("file", 상대, 내가 보냄, 정보, 번호, 상태, 설명)

    def on_file_queued(self, peer, path):
        ref = self._new_ref()
        self._file_refs.append(ref)
        info = {"name": os.path.basename(path), "size": os.path.getsize(path), "path": os.path.abspath(path)}
        self.events.put(("file", peer, True, info, ref, "sending", ""))

    def on_file_sent(self, name, ok, detail):
        ref = self._file_refs.popleft() if self._file_refs else 0
        self.events.put(("sent", ok, detail, ref))

    def on_file_received(self, offer, ok, path, detail):
        if offer is None:
            super().on_file_received(offer, ok, path, detail)
            return
        info = {"name": os.path.basename(path) if ok else offer.name, "size": offer.file_size,
                "path": os.path.abspath(path) if ok else ""}
        self.events.put(("file", offer.src, False, info, 0, "ok" if ok else "bad", detail))

    def on_question(self, act):
        if isinstance(act, AskUser):
            self.unhide(act.src)  # 질문 자체는 창이 state()에서 읽어 간다

    def leave(self, mac: bytes) -> None:
        """채팅방 나가기: 목록에서 빼고, 기록은 events를 받는 쪽이 지운다."""
        self.hidden.add(mac)
        self.drop_later(mac)
        if self.target == mac:
            others = [m for m, seen in self.last_seen.items() if m not in self.hidden]
            self.target = max(others, key=self.last_seen.get, default=None)
        self.events.put(("left", mac))

    def unhide(self, mac: bytes) -> None:
        if mac in self.hidden:
            self.hidden.discard(mac)
            self.events.put(("unhide", mac))
            if self.target is None:
                self.target = mac

    def unhide_all(self) -> None:
        for mac in list(self.hidden):
            self.unhide(mac)

    def _need_target(self) -> bool:
        # 창에서는 상대를 알아서 찾아 고르지 않는다 (나간 상대가 골라질 수 있다)
        if self.target is None:
            self.show("(보낼 상대가 없습니다. 왼쪽에서 상대를 골라 주세요)")
        return self.target is not None

    def _notice(self, src, payload):
        super()._notice(src, payload)
        if self.target in self.hidden:  # 접속 신호만으로는 나간 방을 다시 열지 않는다
            self.target = None
        if src in self.last_seen:  # 무엇이든 왔으면 켜져 있는 것 (파일 전송 중 오해 방지)
            self.last_seen[src] = self.clock()
        name = read_hello_ack(payload, self._name_session)
        if name is not None:
            self.names[src] = name
            self.last_seen[src] = self.clock()
            if self.target is None and src not in self.hidden:
                self.target = src
        else:
            try:
                if decode(payload)[0].msg_type is MsgType.HELLO:
                    self.last_seen[src] = self.clock()
                    self._want_name(src)
            except DiscardFrame:
                pass

    def step(self, wait: float = 0.05) -> None:
        now = self.clock()
        if now >= self._next_presence:
            self.transport.send(BROADCAST, hello(self._name_session))
            self._next_presence = now + PRESENCE_EVERY
        super().step(wait)
        self._watch_presence()
        self._send_held()
        self._send_reads()

    def _watch_presence(self) -> None:
        now = self.clock()
        for mac, seen in self.last_seen.items():
            if seen == NEVER:
                continue
            online = now - seen < OFFLINE_AFTER
            before = self._online.get(mac)
            self._online[mac] = online
            if before is not None and before != online and mac not in self.hidden:  # 처음 본 상대는 알리지 않는다
                what = "다시 들어왔어요" if online else "나갔어요"
                self.events.put(("presence", mac, f"{self.name_of(mac)} 님이 {what}"))

    def restore(self, people: list[tuple[bytes, str]]) -> None:
        """지난번에 이야기한 상대를 (최근 순으로) 목록에 올린다."""
        for mac, name in people:
            if name:
                self.names.setdefault(mac, name)
            self.last_seen.setdefault(mac, NEVER)
        if people and self.target is None:
            self.target = people[0][0]

    def set_recv_dir(self, path: str) -> bool:
        if self.receiver.active:
            return False
        self.store.set_dir(path)
        self.recv_dir = path
        return True

    def rename(self, name: str) -> None:
        # 상대는 3초마다 이름을 다시 묻기 때문에 곧 새 이름이 보인다
        self.receiver.name = name

    def online(self, mac: bytes) -> bool:
        return self.clock() - self.last_seen.get(mac, NEVER) < OFFLINE_AFTER

    def say(self, text: str) -> None:
        mac = self.target
        # 꺼진 게 확실한 상대에게 쓴 글은 켜질 때까지 갖고 있는다
        if mac in self.last_seen and not self.online(mac) and len(text.encode("utf-8")) <= MAX_TEXT_BYTES:
            ref = self._new_ref()
            self.hold(mac, text, ref)
            self.events.put(("mine", mac, text, ref, "waiting"))
        elif self.send_text(text):
            ref = self._new_ref()
            self._text_refs.append(ref)
            self.events.put(("mine", self.target, text, ref, "sending"))
        else:
            self.events.put(("restore", text))

    def hold(self, mac: bytes, text: str, ref: int) -> None:
        self.later.setdefault(mac, []).append((ref, text))

    def drop_later(self, mac: bytes) -> None:
        """기록을 지우거나 방을 나가면 보내려고 갖고 있던 글도 버린다."""
        self.later.pop(mac, None)
        self.reads.pop(mac, None)

    def _send_held(self) -> None:
        for mac in [m for m in self.later if self.online(m)]:
            for ref, text in self.later.pop(mac):
                self.outbox.append((mac, text))
                self._text_refs.append(ref)
                self.events.put(("sending", ref))

    def select(self, mac: bytes) -> None:
        self.target = mac

    def answer(self, session_id: int, yes: bool) -> None:
        if self.questions and self.questions[0][1].session_id == session_id:
            self._answer(yes)

    def state(self) -> tuple:
        """창에 그릴 현재 상태: (상대, 목록, 질문, 진행 상황)."""
        now = self.clock()
        people = tuple(sorted(
            (self.name_of(mac), mac, now - seen < OFFLINE_AFTER) for mac, seen in self.last_seen.items()
            if mac not in self.hidden
        ))
        question = self.questions[0][1] if self.questions else None
        progress = []
        sending = self.file_sending
        if sending and sending.acked_chunks:
            percent = sending.acked_chunks * 100 // sending.offer.chunk_count
            progress.append(f"보내는 중: {self.file_name} {percent}%")
        a = self.receiver.active
        if a and a.phase is Phase.RECEIVING and a.offer.chunk_count:
            progress.append(f"받는 중: {a.name} {a.expected * 100 // a.offer.chunk_count}%")
        return self.target, people, question, "   ".join(progress)


def question_text(act, name_of) -> tuple[str, str, str]:
    """(질문 글, 예 버튼, 아니오 버튼)."""
    lines = []
    if isinstance(act, AskUser):
        lines.append(f"{name_of(act.src)} 님이 파일을 보냅니다: {act.name} ({size_text(act.file_size)})")
    if act.safety:
        if act.key_changed:
            lines.append("경고: 전에 확인한 상대의 키가 바뀌었습니다. 다른 사람일 수 있습니다!")
        else:
            lines.append("처음 만난 상대입니다.")
        lines.append("상대 화면의 번호와 똑같은지 확인하세요.")
        lines += [f"      {x}" for x in act.safety]
    if isinstance(act, AskUser):
        return "\n".join(lines), "받기", "거절"
    return "\n".join(lines), "같아요", "달라요"


class Window:
    def __init__(self, root: tk.Tk, chat: WindowChat, my_name: str) -> None:
        self.root, self.chat, self.events = root, chat, chat.events
        self.commands: queue.Queue = queue.Queue()
        self.stop = threading.Event()
        self.logs: dict[bytes | None, list[dict]] = {}
        self.waiting: list[dict] = []  # 전달 확인을 기다리는 내 글 (보낸 순서대로)
        self.unread: dict[bytes, int] = {}
        self.target: bytes | None = None
        self.names: dict[bytes, str] = {}
        self.people: tuple = ()
        self.question = None
        self._build(my_name)
        self.worker = threading.Thread(target=self._work, daemon=True)
        self.worker.start()
        self.root.after(100, self._tick)
        self.root.protocol("WM_DELETE_WINDOW", self.close)

    # ----- 화면 만들기 -----

    def _build(self, my_name: str) -> None:
        self.root.title(f"Chatocol - {my_name}")
        self.root.geometry("720x560")
        self.root.minsize(520, 400)

        left = ttk.Frame(self.root, padding=(8, 8, 0, 8))
        left.pack(side="left", fill="y")
        ttk.Label(left, text="상대", font=FONT).pack(anchor="w")
        self.list = tk.Listbox(left, width=22, font=FONT, activestyle="none", exportselection=False)
        self.list.pack(fill="y", expand=True)
        self.list.bind("<<ListboxSelect>>", self._on_pick)
        ttk.Button(left, text="받은 파일 폴더", command=self._open_folder).pack(fill="x", pady=(6, 0))

        right = ttk.Frame(self.root, padding=8)
        right.pack(side="left", fill="both", expand=True)
        self.header = ttk.Label(right, text="상대를 찾는 중...", font=(FONT[0], 11, "bold"))
        self.header.pack(anchor="w")

        # 아래부터 붙여야 창을 줄여도 입력칸이 사라지지 않는다
        bottom = ttk.Frame(right)
        bottom.pack(side="bottom", fill="x")
        self.entry = ttk.Entry(bottom, font=FONT)
        self.entry.pack(side="left", fill="x", expand=True, ipady=3)
        ttk.Button(bottom, text="파일", width=6, command=self._pick_file).pack(side="left", padx=(6, 0))
        ttk.Button(bottom, text="전송", width=6, command=self._send).pack(side="left", padx=(6, 0))
        # 한글 조합 중에 엔터를 치면 마지막 글자가 늦게 들어올 수 있어 잠깐 뒤에 읽는다
        self.entry.bind("<Return>", lambda e: self.root.after(20, self._send))
        self.status = ttk.Label(right, text="", font=FONT)
        self.status.pack(side="bottom", anchor="w", pady=2)

        self.ask = tk.Frame(right, background="#fff3c4", padx=8, pady=6)
        self.ask_label = tk.Label(self.ask, background="#fff3c4", justify="left", font=FONT, wraplength=440)
        self.ask_label.pack(anchor="w")
        buttons = tk.Frame(self.ask, background="#fff3c4")
        buttons.pack(anchor="e")
        self.yes = ttk.Button(buttons, command=lambda: self._answer(True))
        self.yes.pack(side="left", padx=4)
        self.no = ttk.Button(buttons, command=lambda: self._answer(False))
        self.no.pack(side="left")

        self.body = ttk.Frame(right)
        self.body.pack(side="top", fill="both", expand=True, pady=(4, 0))
        self.view = tk.Text(self.body, font=FONT, wrap="word", state="disabled", padx=8, pady=8,
                            background="#ffffff", foreground="#000000")
        scroll = ttk.Scrollbar(self.body, command=self.view.yview)
        self.view.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.view.pack(side="left", fill="both", expand=True)
        self.view.tag_configure("mine", justify="right", background="#fff0a8", lmargin1=80, lmargin2=80,
                                spacing1=4, spacing3=2)
        self.view.tag_configure("theirs", justify="left", background="#e8eef5", rmargin=80,
                                spacing1=4, spacing3=2)
        self.view.tag_configure("note", justify="center", foreground="#777777", spacing1=4)
        self.view.tag_configure("mark", justify="right", foreground="#888888", font=(FONT[0], 8))
        self.view.tag_configure("theirtime", justify="left", foreground="#888888", font=(FONT[0], 8))
        self.view.tag_configure("fail", justify="right", foreground="#cc0000", font=(FONT[0], 8))
        self.entry.focus_set()

    # ----- 대화 스레드 -----

    def _work(self) -> None:
        last = 0.0
        try:
            while not self.stop.is_set():
                while not self.commands.empty():
                    self.commands.get()()
                self.chat.step()
                if time.monotonic() - last > 0.2:
                    last = time.monotonic()
                    self.events.put(("state", self.chat.state(), dict(self.chat.names)))
            for sender in self.chat._senders():
                self.chat._apply(sender.cancel(self.chat.clock()), from_sender=True)
            self.chat._apply(self.chat.receiver.cancel(self.chat.clock()))
        except Exception as e:  # 뒤에서 조용히 멈추지 않고 알려 준다
            self.events.put(("crash", f"{type(e).__name__}: {e}"))

    # ----- 대화에서 온 일 처리 -----

    def _tick(self) -> None:
        changed = False
        while not self.events.empty():
            event = self.events.get()
            kind = event[0]
            if kind == "state":
                changed |= self._apply_state(event[1], event[2])
                continue
            changed = True
            if kind == "text":
                src, text = event[1], event[2]
                self._add(src, "theirs", text)
                if src != self.target and self.target is not None:
                    self.unread[src] = self.unread.get(src, 0) + 1
                    self._draw_list()
                if self.root.focus_displayof() is None:
                    self.root.bell()
            elif kind == "mine":
                self.waiting.append(self._add(event[1], "mine", event[2]))
            elif kind == "sent" and self.waiting:
                entry = self.waiting.pop(0)
                entry["mark"] = "전달됨" if event[1] else f"전달 실패: {event[2]}"
                entry["ok"] = event[1]
            elif kind == "note":
                self._add(self.target, "note", event[1].strip("()"))
            elif kind == "presence":
                self._add(event[1], "note", event[2])
            elif kind == "file":
                self._add(event[1], "note", f"파일: {event[3]['name']}")
            elif kind == "restore" and not self.entry.get():
                self.entry.insert(0, event[1])
            elif kind == "crash":
                messagebox.showerror("Chatocol", f"문제가 생겨 멈췄습니다.\n{event[1]}")
        if changed:
            self._draw()
        self.root.after(100, self._tick)

    def _apply_state(self, state: tuple, names: dict) -> bool:
        target, people, question, progress = state
        self.names = names
        self.status.configure(text=progress)
        changed = False
        if target != self.target:
            if self.target is None:  # 상대가 정해지기 전의 안내를 옮겨 온다
                self.logs[target] = self.logs.pop(None, []) + self.logs.get(target, [])
            self.target = target
            self.unread.pop(target, None)
            changed = True
        if people != self.people or changed:
            self.people = people
            self._draw_list()
        if question != self.question:
            self.question = question
            self._draw_question()
        self.header.configure(text=self._name(target) if target else "상대를 찾는 중...")
        return changed

    # ----- 그리기 -----

    def _name(self, mac: bytes) -> str:
        return self.names.get(mac) or mac.hex(":")[-5:]

    def _add(self, peer, kind: str, text: str) -> dict:
        entry = {"kind": kind, "text": text, "time": time.strftime("%H:%M"), "mark": "", "ok": True}
        self.logs.setdefault(peer, []).append(entry)
        return entry

    def _draw(self) -> None:
        self.view.configure(state="normal")
        self.view.delete("1.0", "end")
        for e in self.logs.get(self.target, [])[-500:]:
            if e["kind"] == "note":
                self.view.insert("end", e["text"] + "\n", "note")
                continue
            self.view.insert("end", f" {e['text']} \n", e["kind"])
            if e["kind"] == "mine":
                mark = e["mark"] or "보내는 중..."
                self.view.insert("end", f"{e['time']}  {mark}\n", "mark" if e["ok"] else "fail")
            else:
                self.view.insert("end", f"{e['time']}\n", "theirtime")
        self.view.configure(state="disabled")
        self.view.see("end")

    def _draw_list(self) -> None:
        self.list.delete(0, "end")
        for i, (name, mac, online) in enumerate(self.people):
            count = f"  ({self.unread[mac]})" if self.unread.get(mac) else ""
            self.list.insert("end", f"{'●' if online else '○'} {name}{count}")
            self.list.itemconfigure(i, foreground="#000000" if online else "#999999")
            if mac == self.target:
                self.list.selection_set(i)

    def _draw_question(self) -> None:
        if self.question is None:
            self.ask.pack_forget()
            return
        text, yes, no = question_text(self.question, self._name)
        self.ask_label.configure(text=text)
        self.yes.configure(text=yes)
        self.no.configure(text=no)
        self.ask.pack(side="bottom", fill="x", pady=(4, 0), before=self.body)
        self.root.bell()

    # ----- 사용자가 한 일 -----

    def _send(self) -> None:
        text = self.entry.get()
        if not text.strip():
            return
        self.entry.delete(0, "end")
        self.commands.put(lambda: self.chat.say(text))

    def _pick_file(self) -> None:
        path = filedialog.askopenfilename(title="보낼 파일")
        if path:
            self.commands.put(lambda: self.chat.send_file(os.path.normpath(path)))

    def _answer(self, yes: bool) -> None:
        if self.question is not None:
            session_id = self.question.session_id
            self.commands.put(lambda: self.chat.answer(session_id, yes))

    def _on_pick(self, _event=None) -> None:
        chosen = self.list.curselection()
        if chosen and chosen[0] < len(self.people):
            mac = self.people[chosen[0]][1]
            self.commands.put(lambda: self.chat.select(mac))

    def _open_folder(self) -> None:
        os.makedirs(self.chat.recv_dir, exist_ok=True)
        os.startfile(os.path.abspath(self.chat.recv_dir))

    def close(self) -> None:
        self.stop.set()
        self.worker.join(timeout=3)
        self.root.destroy()


def show_error(message: str) -> None:
    """창을 띄우기 전에 난 오류 (더블클릭으로 켜면 까만 창이 없어서 창으로 알린다)."""
    root = tk.Tk()
    root.withdraw()
    messagebox.showerror("Chatocol", message)
    root.destroy()


def run_window(chat: WindowChat, my_name: str) -> int:
    root = tk.Tk()
    Window(root, chat, my_name)
    root.mainloop()
    return 0
