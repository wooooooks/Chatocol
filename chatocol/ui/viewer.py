"""관찰창: 주고받는 Chatocol 프레임을 목록, 해석, 바이트(헥사)로 보여 준다.

캡처와 저장 함수는 main.py가 만들어 넘겨준다 (이 파일은 core만 안다).
"""
from __future__ import annotations

import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from typing import Callable

from chatocol.core.dissect import Dissector, Frame, mac_text

MAX_FRAMES = 20_000
FIELD_COLORS = ["#d6ecff", "#ffe8c2", "#dcf5d0", "#f4dcf7", "#fff6b3", "#d3f1ee"]
MONO = ("Consolas", 10)


class Viewer:
    def __init__(self, root: tk.Tk, source, save: Callable[[str, list], int]) -> None:
        self.root, self.source, self.save = root, source, save
        self.dissector = Dissector()
        self.frames: dict[str, Frame] = {}  # 목록의 줄 id → 프레임
        self.order: list[str] = []
        self.number = 0
        self.resent = 0
        self.running = True
        self.current: Frame | None = None
        self.hide_data = tk.BooleanVar(value=False)
        self.follow = tk.BooleanVar(value=True)
        self._build()
        self.root.after(100, self._tick)

    # ----- 화면 만들기 -----

    def _build(self) -> None:
        self.root.title(f"Chatocol 관찰창 - 내 MAC {mac_text(self.source.mac)}")
        self.root.geometry("1100x700")

        bar = ttk.Frame(self.root, padding=6)
        bar.pack(fill="x")
        self.toggle_button = ttk.Button(bar, text="■ 멈춤", command=self._toggle)
        self.toggle_button.pack(side="left")
        ttk.Button(bar, text="지우기", command=self._clear).pack(side="left", padx=4)
        ttk.Button(bar, text="저장 (.pcap)", command=self._save).pack(side="left")
        ttk.Checkbutton(bar, text="파일 조각·확인 숨기기", variable=self.hide_data,
                        command=self._redraw).pack(side="left", padx=12)
        ttk.Checkbutton(bar, text="새 줄 따라가기", variable=self.follow).pack(side="left")
        self.status = ttk.Label(bar, text="")
        self.status.pack(side="right")

        panes = ttk.PanedWindow(self.root, orient="vertical")
        panes.pack(fill="both", expand=True, padx=6, pady=(0, 6))

        top = ttk.Frame(panes)
        panes.add(top, weight=3)
        self.list = ttk.Treeview(top, columns=("time", "dir", "kind", "summary"), show="headings",
                                 selectmode="browse")
        for key, title, width, stretch in (
            ("time", "시각", 110, False), ("dir", "방향", 160, False),
            ("kind", "종류", 90, False), ("summary", "내용", 600, True),
        ):
            self.list.heading(key, text=title)
            self.list.column(key, width=width, stretch=stretch)
        self.list.tag_configure("resent", background="#ffe3b0")
        self.list.tag_configure("problem", background="#ffd0d0")
        scroll = ttk.Scrollbar(top, orient="vertical", command=self.list.yview)
        self.list.configure(yscrollcommand=scroll.set)
        self.list.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        self.list.bind("<<TreeviewSelect>>", self._on_select)

        bottom = ttk.PanedWindow(panes, orient="horizontal")
        panes.add(bottom, weight=2)

        self.detail = ttk.Treeview(bottom, columns=("name", "value"), show="headings", selectmode="browse")
        self.detail.heading("name", text="항목")
        self.detail.heading("value", text="값")
        self.detail.column("name", width=150, stretch=False)
        self.detail.column("value", width=280)
        for i, color in enumerate(FIELD_COLORS):
            self.detail.tag_configure(f"c{i}", background=color, foreground="#000000")
        bottom.add(self.detail, weight=1)
        self.detail.bind("<<TreeviewSelect>>", self._on_field)

        self.hex = tk.Text(bottom, width=74, font=MONO, wrap="none", cursor="arrow",
                           background="#ffffff", foreground="#000000")
        for i, color in enumerate(FIELD_COLORS):
            self.hex.tag_configure(f"c{i}", background=color)
        self.hex.tag_configure("picked", background="#1f5fbf", foreground="#ffffff")
        self.hex.tag_raise("picked")
        self.hex.bind("<Button-1>", self._on_byte)
        self.hex.configure(state="disabled")
        bottom.add(self.hex, weight=1)

    # ----- 프레임 받기 -----

    def _tick(self) -> None:
        batch = self.source.poll()
        if self.running:
            last = None
            for when, raw in batch:
                frame = self.dissector.dissect(when, raw)
                self.number += 1
                iid = str(self.number)
                self.frames[iid] = frame
                self.order.append(iid)
                self.resent += frame.resent
                if self._visible(frame):
                    self._insert(iid, frame)
                    last = iid
            self._trim()
            if last and self.follow.get():
                self.list.see(last)
        self._update_status()
        self.root.after(100, self._tick)

    def _visible(self, frame: Frame) -> bool:
        if not self.hide_data.get() or frame.resent or frame.problem:
            return True
        return frame.kind not in ("DATA", "ACK")

    def _insert(self, iid: str, f: Frame) -> None:
        mine = f.src == self.source.mac
        other = mac_text(f.dst if mine else f.src)[-8:]
        direction = f"▶ 보냄  …{other}" if mine else f"◀ 받음  …{other}"
        clock = time.strftime("%H:%M:%S", time.localtime(f.time)) + f".{int(f.time * 1000) % 1000:03d}"
        summary = ("(다시 보냄) " if f.resent else "") + f.summary
        tags = ("problem",) if f.problem else ("resent",) if f.resent else ()
        self.list.insert("", "end", iid=iid, values=(clock, direction, f.kind, summary), tags=tags)

    def _trim(self) -> None:
        extra = len(self.order) - MAX_FRAMES
        if extra <= 0:
            return
        for iid in self.order[:extra]:
            self.frames.pop(iid, None)
            if self.list.exists(iid):
                self.list.delete(iid)
        del self.order[:extra]

    def _update_status(self) -> None:
        state = "보는 중" if self.running else "멈춤"
        self.status.configure(text=f"{state} · 프레임 {len(self.order):,}개 · 다시 보냄 {self.resent:,}개")

    # ----- 버튼 -----

    def _toggle(self) -> None:
        self.running = not self.running
        self.toggle_button.configure(text="■ 멈춤" if self.running else "▶ 시작")

    def _clear(self) -> None:
        self.list.delete(*self.list.get_children())
        self.detail.delete(*self.detail.get_children())
        self._show_hex(None)
        self.current = None
        self.frames.clear()
        self.order.clear()
        self.resent = 0
        self.dissector = Dissector()

    def _redraw(self) -> None:
        self.list.delete(*self.list.get_children())
        for iid in self.order:
            if self._visible(self.frames[iid]):
                self._insert(iid, self.frames[iid])

    def _save(self) -> None:
        if not self.order:
            messagebox.showinfo("저장", "저장할 프레임이 없습니다.")
            return
        path = filedialog.asksaveasfilename(
            title="저장 (암호화 전이라 파일 내용이 그대로 담깁니다)",
            defaultextension=".pcap", filetypes=[("패킷 캡처", "*.pcap")],
            initialfile=time.strftime("chatocol_%Y%m%d_%H%M%S.pcap"),
        )
        if not path:
            return
        try:
            count = self.save(path, [(self.frames[i].time, self.frames[i].raw) for i in self.order])
        except OSError as e:
            messagebox.showerror("저장 실패", str(e))
            return
        messagebox.showinfo("저장", f"{count:,}개를 저장했습니다.\n{path}")

    # ----- 상세 보기 -----

    def _on_select(self, _event=None) -> None:
        chosen = self.list.selection()
        if not chosen or chosen[0] not in self.frames:
            return
        self.current = self.frames[chosen[0]]
        self.detail.delete(*self.detail.get_children())
        for i, fld in enumerate(self.current.fields):
            self.detail.insert("", "end", iid=str(i), values=(fld.name, fld.value),
                               tags=(f"c{i % len(FIELD_COLORS)}",))
        self._show_hex(self.current)

    def _show_hex(self, frame: Frame | None) -> None:
        self.hex.configure(state="normal")
        self.hex.delete("1.0", "end")
        if frame:
            raw = frame.raw
            for off in range(0, len(raw), 16):
                row = raw[off:off + 16]
                hexes = " ".join(f"{b:02X}" for b in row)
                text = "".join(chr(b) if 32 <= b < 127 else "." for b in row)
                self.hex.insert("end", f"{off:04X}  {hexes:<47}  {text}\n")
            for i, fld in enumerate(frame.fields):
                self._paint(f"c{i % len(FIELD_COLORS)}", fld.start, fld.length)
        self.hex.configure(state="disabled")

    def _paint(self, tag: str, start: int, length: int) -> None:
        for pos in range(start, start + length):
            line, col = pos // 16 + 1, pos % 16
            self.hex.tag_add(tag, f"{line}.{6 + col * 3}", f"{line}.{8 + col * 3}")
            self.hex.tag_add(tag, f"{line}.{55 + col}", f"{line}.{56 + col}")

    def _on_field(self, _event=None) -> None:
        chosen = self.detail.selection()
        if not chosen or not self.current:
            return
        fld = self.current.fields[int(chosen[0])]
        self.hex.tag_remove("picked", "1.0", "end")
        self._paint("picked", fld.start, fld.length)
        self.hex.see(f"{fld.start // 16 + 1}.0")

    def _on_byte(self, event) -> None:
        if not self.current:
            return
        line, col = map(int, self.hex.index(f"@{event.x},{event.y}").split("."))
        if 6 <= col < 53:
            pos = (line - 1) * 16 + (col - 6) // 3
        elif 55 <= col < 71:
            pos = (line - 1) * 16 + col - 55
        else:
            return
        for i, fld in enumerate(self.current.fields):
            if fld.start <= pos < fld.start + fld.length:
                self.detail.selection_set(str(i))
                self.detail.see(str(i))
                return


def run_viewer(source, save: Callable[[str, list], int]) -> int:
    root = tk.Tk()
    Viewer(root, source, save)
    root.mainloop()
    return 0
