"""메신저 창의 패킷 분석: 캡처한 프레임을 모아 두고 화면에 줄 모양으로 내준다.

캡처를 여는 함수와 저장 함수는 main.py가 넘겨준다 (이 파일은 core만 안다).
캡처는 메신저를 켤 때 시작한다. 분석 화면을 열기 전의 대화도 볼 수 있게.
"""
from __future__ import annotations

import heapq
import threading
import time
from collections import deque
from typing import Callable, Iterator, Optional

from chatocol.core.dissect import Dissector, Frame, mac_text
from chatocol.core.header import DiscardFrame, Header, MsgType, decode

# 종류별로 따로 보관한다. 파일 조각이나 접속 신호가 많아도 대화 흐름이 밀려나지 않게.
KEEP = {"main": 3_000, "bulk": 10_000, "hello": 200, "junk": 300}
PAGE_ROWS = 300  # 화면에 한 번에 보내는 줄 수
MAX_STEPS = 200  # 흐름 그림의 최대 줄 수
KEEP_TRANSFERS = 200  # 통계를 기억하는 파일 전송 수
TAG_LEN = 16  # 암호화하면 조각마다 붙는 인증 값
ETH_LEN = 14
BROADCAST = b"\xff" * 6

# 흐름 그림에 쓰는 쉬운 말
SAYS = {
    "KEY_INIT": "열쇠 만들자", "KEY_RESP": "좋아, 열쇠 만들었어",
    "OFFER": "파일 보내도 될까?", "ACCEPT": "좋아, 보내", "REJECT": "거절할게",
    "DATA": "파일 조각", "ACK": "여기까지 받았어", "END": "다 보냈어", "END_ACK": "결과 알려줄게",
    "CANCEL": "그만할게", "TEXT": "메시지", "TEXT_ACK": "잘 받았어", "READ": "읽었어",
    "HELLO": "누구 있어?", "HELLO_ACK": "나 있어",
}


def _bucket(kind: str) -> str:
    if kind == "?":  # 해석 못 한 것 (남의 데이터)
        return "junk"
    if kind in ("DATA", "ACK"):
        return "bulk"
    return "hello" if kind in ("HELLO", "HELLO_ACK") else "main"


def _header(frame: Frame) -> Optional[tuple[Header, int]]:
    """(헤더, 데이터 길이). 해석할 수 없는 프레임이면 None."""
    try:
        h, body = decode(frame.raw[ETH_LEN:])
    except DiscardFrame:
        return None
    return h, len(body)


class PacketLog:
    """대화 스레드(pump)와 화면(나머지)이 함께 부르므로 잠금을 쓴다."""

    def __init__(self, open_capture: Callable, save: Callable[[str, list], int]) -> None:
        self._open, self._save = open_capture, save
        self._source = None
        self._lock = threading.Lock()
        self._frames: dict[str, deque[tuple[int, Frame]]] = {name: deque() for name in KEEP}
        self._dissector = Dissector()
        self._transfers: dict[int, dict] = {}  # 세션 → 파일 전송 통계 (프레임을 버려도 남는다)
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
                name = _bucket(frame.kind)
                self._frames[name].append((self._number, frame))
                if len(self._frames[name]) > KEEP[name]:
                    self._frames[name].popleft()
                if frame.kind == "DATA":
                    self._count_data(frame)

    def _count_data(self, frame: Frame) -> None:
        parsed = _header(frame)
        if not parsed:
            return
        h, length = parsed
        t = self._transfers.get(h.session_id)
        if t is None:
            t = self._transfers[h.session_id] = {
                "first": frame.time, "last": frame.time, "chunks": 0, "resent": 0, "bytes": 0}
            if len(self._transfers) > KEEP_TRANSFERS:
                del self._transfers[next(iter(self._transfers))]
        t["last"] = frame.time
        if frame.resent:
            t["resent"] += 1
        else:
            t["chunks"] += 1
            t["bytes"] += max(0, length - (TAG_LEN if h.encrypted else 0))

    def _newest_first(self) -> Iterator[tuple[int, Frame]]:
        return heapq.merge(*(reversed(q) for q in self._frames.values()), key=lambda x: x[0], reverse=True)

    def rows(self, after: int, hide_data: bool, hide_hello: bool = False) -> dict:
        """번호가 after보다 큰 줄들 (많으면 최근 것만)."""
        with self._lock:
            found = []
            for number, f in self._newest_first():
                if number <= after or len(found) >= PAGE_ROWS:
                    break
                if hide_data and f.kind in ("DATA", "ACK") and not (f.resent or f.problem):
                    continue
                if hide_hello and f.kind in ("HELLO", "HELLO_ACK") and not f.problem:
                    continue
                found.append(self._row(number, f))
            found.reverse()
            return {"rows": found, "last": self._number, "total": self._count(),
                    "resent": self._resent, "running": self.running}

    def _mine(self, f: Frame) -> bool:
        return f.src == self._source.mac

    def _row(self, number: int, f: Frame) -> dict:
        mine = self._mine(f)
        clock = time.strftime("%H:%M:%S", time.localtime(f.time)) + f".{int(f.time * 1000) % 1000:03d}"
        return {"n": number, "time": clock, "mine": mine,
                "other": mac_text(f.dst if mine else f.src)[-8:], "kind": f.kind,
                "summary": ("(다시 보냄) " if f.resent else "") + f.summary,
                "mark": "problem" if f.problem else "resent" if f.resent else ""}

    def _find(self, number: int) -> Optional[Frame]:
        return next((f for n, f in self._newest_first() if n == number), None)

    def detail(self, number: int) -> dict | None:
        with self._lock:
            f = self._find(number)
            if f is None:
                return None
            return {"hex": f.raw.hex(),
                    "fields": [{"name": x.name, "value": x.value, "start": x.start,
                                "length": x.length} for x in f.fields]}

    def flow(self, number: int) -> dict | None:
        """이 프레임과 같은 건(세션 ID)에 속한 것들을 순서대로. 흐름 그림용."""
        with self._lock:
            picked = self._find(number)
            parsed = picked and _header(picked)
            if not parsed:
                return None
            session = parsed[0].session_id
            frames = []
            for n, f in self._newest_first():
                other = _header(f)
                if other and other[0].session_id == session:
                    frames.append((n, f, other[0].encrypted))
            frames.reverse()
            return {"steps": self._steps(frames), "peer": self._peer_of(frames),
                    "stats": self._stats(session)}

    def _steps(self, frames: list) -> list[dict]:
        """연달아 같은 것은 한 줄로, 파일 조각과 확인은 묶음 한 줄로."""
        steps: list[dict] = []
        start = frames[0][1].time
        for n, f, encrypted in frames:
            bulk = f.kind in ("DATA", "ACK")
            mine = self._mine(f)
            last = steps[-1] if steps else None
            if bulk and last and last["bulk"]:
                last["data" if f.kind == "DATA" else "acks"] += 1
                continue
            if not bulk and last and (last["kind"], last["mine"]) == (f.kind, mine):
                last["count"] += 1
                continue
            steps.append({
                "n": n, "kind": f.kind, "mine": mine, "bulk": bulk, "locked": encrypted,
                "says": SAYS.get(f.kind, f.kind), "ms": round((f.time - start) * 1000), "count": 1,
                "data": int(f.kind == "DATA"), "acks": int(f.kind == "ACK"),
            })
        for step in steps:
            if step["bulk"]:
                # 묶음의 방향은 조각이 가는 방향 (첫 줄이 확인이면 반대로)
                if step["kind"] == "ACK" and step["data"]:
                    step["mine"] = not step["mine"]
                step["says"] = (f"파일 조각 {step['data']:,}개 (확인 {step['acks']:,}번)"
                                if step["data"] else f"확인 {step['acks']:,}번")
        return steps[-MAX_STEPS:]

    def _peer_of(self, frames: list) -> str:
        for _, f, _ in frames:
            other = f.dst if self._mine(f) else f.src
            if other != BROADCAST:
                return other.hex()
        return ""

    def _stats(self, session: int) -> Optional[dict]:
        t = self._transfers.get(session)
        if not t:
            return None
        seconds = t["last"] - t["first"]
        total = t["chunks"] + t["resent"]
        return {"bytes": t["bytes"], "seconds": round(seconds, 2),
                "speed": round(t["bytes"] / seconds) if seconds >= 0.05 else None,
                "chunks": t["chunks"], "resent": t["resent"],
                "resent_percent": round(t["resent"] * 100 / total, 1)}

    def toggle(self) -> bool:
        with self._lock:
            self.running = not self.running
            return self.running

    def clear(self) -> None:
        with self._lock:
            for q in self._frames.values():
                q.clear()
            self._transfers.clear()
            self._resent = 0
            self._dissector = Dissector()

    def _count(self) -> int:
        return sum(len(q) for q in self._frames.values())

    def count(self) -> int:
        with self._lock:
            return self._count()

    def save(self, path: str) -> int:
        with self._lock:
            frames = [(f.time, f.raw) for _, f in self._newest_first()]
        frames.reverse()
        return self._save(path, frames)

    def close(self) -> None:
        with self._lock:
            if self._source is not None:
                self._source.close()
                self._source = None
