"""메신저 창의 패킷 분석: 캡처한 프레임을 모아 두고 화면에 줄 모양으로 내준다.

캡처를 여는 함수와 저장 함수는 main.py가 넘겨준다 (이 파일은 core만 안다).
캡처는 메신저를 켤 때 시작한다. 분석 화면을 열기 전의 대화도 볼 수 있게.
"""
from __future__ import annotations

import threading
import time
from collections import deque
from typing import Callable

from chatocol.core.dissect import Dissector, Frame, mac_text

MAX_FRAMES = 5_000  # 넘으면 오래된 것부터 버린다
PAGE_ROWS = 300  # 화면에 한 번에 보내는 줄 수


class PacketLog:
    """대화 스레드(pump)와 화면(나머지)이 함께 부르므로 잠금을 쓴다."""

    def __init__(self, open_capture: Callable, save: Callable[[str, list], int]) -> None:
        self._open, self._save = open_capture, save
        self._source = None
        self._lock = threading.Lock()
        self._frames: deque[tuple[int, Frame]] = deque()
        self._dissector = Dissector()
        self._number = 0  # 지워도 줄지 않는다 (화면이 어디까지 받았는지 세는 값)
        self._resent = 0
        self.running = True

    def start(self) -> str:
        """캡처를 시작한다. 성공하면 "", 실패하면 이유."""
        with self._lock:
            if self._source is None:
                try:
                    self._source = self._open()
                except (RuntimeError, ValueError, OSError) as e:
                    return str(e)
        return ""

    def pump(self) -> None:
        with self._lock:
            if self._source is None:
                return
            batch = self._source.poll()
            if not self.running:
                return  # 멈춘 동안 온 것은 버린다
            for when, raw in batch:
                frame = self._dissector.dissect(when, raw)
                self._number += 1
                self._resent += frame.resent
                self._frames.append((self._number, frame))
                if len(self._frames) > MAX_FRAMES:
                    self._frames.popleft()

    def rows(self, after: int, hide_data: bool, hide_hello: bool = False) -> dict:
        """번호가 after보다 큰 줄들 (많으면 최근 것만)."""
        with self._lock:
            found = []
            for number, f in reversed(self._frames):
                if number <= after or len(found) >= PAGE_ROWS:
                    break
                if hide_data and f.kind in ("DATA", "ACK") and not (f.resent or f.problem):
                    continue
                if hide_hello and f.kind in ("HELLO", "HELLO_ACK") and not f.problem:
                    continue
                found.append(self._row(number, f))
            found.reverse()
            return {"rows": found, "last": self._number, "total": len(self._frames),
                    "resent": self._resent, "running": self.running}

    def _row(self, number: int, f: Frame) -> dict:
        mine = f.src == self._source.mac
        clock = time.strftime("%H:%M:%S", time.localtime(f.time)) + f".{int(f.time * 1000) % 1000:03d}"
        return {"n": number, "time": clock, "mine": mine,
                "other": mac_text(f.dst if mine else f.src)[-8:], "kind": f.kind,
                "summary": ("(다시 보냄) " if f.resent else "") + f.summary,
                "mark": "problem" if f.problem else "resent" if f.resent else ""}

    def detail(self, number: int) -> dict | None:
        with self._lock:
            for n, f in self._frames:
                if n == number:
                    return {"hex": f.raw.hex(),
                            "fields": [{"name": x.name, "value": x.value, "start": x.start,
                                        "length": x.length} for x in f.fields]}
        return None

    def toggle(self) -> bool:
        with self._lock:
            self.running = not self.running
            return self.running

    def clear(self) -> None:
        with self._lock:
            self._frames.clear()
            self._resent = 0
            self._dissector = Dissector()

    def count(self) -> int:
        with self._lock:
            return len(self._frames)

    def save(self, path: str) -> int:
        with self._lock:
            frames = [(f.time, f.raw) for _, f in self._frames]
        return self._save(path, frames)

    def close(self) -> None:
        with self._lock:
            if self._source is not None:
                self._source.close()
                self._source = None
