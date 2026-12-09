"""명령줄 화면: 보내기, 받기, 수락 질문, 진행률 표시.

운반 계층과 저장소는 main.py가 만들어 넘겨준다 (이 파일은 core와 포트만 안다).
"""
from __future__ import annotations

import os
import queue
import secrets
import sys
import threading
import time
from typing import Optional

from chatocol.core.actions import AskUser, Finished
from chatocol.core.filename import BadName, clean_name
from chatocol.core.header import Reason
from chatocol.core.ports import FileStore, Transport
from chatocol.core.receiver import Receiver
from chatocol.core.sender import ACCEPT_TIMEOUT, Sender

from .runner import run_receive, run_send

YES = {"y", "yes", "ㅇ", "네", "예"}

REASON_TEXT = {
    Reason.OK: "성공",
    Reason.USER: "사용자가 거절/취소",
    Reason.BUSY: "상대가 다른 파일을 받는 중",
    Reason.NO_SPACE: "디스크 공간 부족",
    Reason.HASH_MISMATCH: "파일이 깨짐 (해시 불일치)",
    Reason.BAD_NAME: "허용되지 않는 파일 이름",
    Reason.BAD_OFFER: "잘못된 요청",
    Reason.OTHER: "기타 오류",
}


def mac_text(mac: bytes) -> str:
    return ":".join(f"{b:02x}" for b in mac)


def size_text(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f}{unit}" if unit == "B" else f"{n:.1f}{unit}"
        n /= 1024
    return f"{n}B"


def reason_text(code: int) -> str:
    try:
        return REASON_TEXT[Reason(code)]
    except ValueError:
        return f"알 수 없는 코드 0x{code:02X}"


class _Progress:
    """같은 줄에 진행률을 0.5초마다 다시 그린다."""

    def __init__(self, total_chunks: int, chunk_size: int, file_size: int) -> None:
        self.total, self.chunk, self.size = total_chunks, chunk_size, file_size
        self.start = time.monotonic()
        self._last = 0.0

    def show(self, done_chunks: int, label: str) -> None:
        now = time.monotonic()
        if now - self._last < 0.5 or self.total == 0:
            return
        self._last = now
        done = min(done_chunks * self.chunk, self.size)
        speed = done / max(now - self.start, 1e-6)
        print(f"\r  {label} {done_chunks}/{self.total} 조각, {size_text(done)}/{size_text(self.size)}, "
              f"{size_text(int(speed))}/s   ", end="", flush=True)

    def end(self) -> None:
        if self._last:
            print()


# ----- 보내기 -----

def send(transport: Transport, store: FileStore, path: str, to_mac: bytes) -> int:
    if not os.path.isfile(path):
        print(f"[보내기] 파일이 없습니다: {path}")
        return 2
    name = os.path.basename(path)
    try:
        clean_name(name)
    except BadName as e:
        print(f"[보내기] 상대가 받을 수 없는 이름입니다: {e}")
        return 2
    sender = Sender(store, path, name, to_mac, secrets.randbits(32), transport.max_payload)
    o = sender.offer
    print(f"[보내기] {name} ({size_text(o.file_size)}, 조각 {o.chunk_count}개 x {o.chunk_size}B) -> {mac_text(to_mac)}")
    print(f"[보내기] 상대의 수락을 기다리는 중... (최대 {ACCEPT_TIMEOUT:.0f}초, Ctrl+C로 취소)")

    bar = _Progress(o.chunk_count, o.chunk_size, o.file_size)
    result = run_send(sender, transport, report=print, progress=lambda s: bar.show(s.acked_chunks, "보냄"))
    bar.end()
    if result.ok:
        secs = time.monotonic() - bar.start
        print(f"[보내기] 완료: {name} ({size_text(o.file_size)}, {secs:.1f}초)")
        return 0
    print(f"[보내기] 실패: {result.detail} - {reason_text(result.reason)}")
    return 1


# ----- 받기 -----

class ConsoleAsker:
    """수락 질문. 입력은 별도 스레드가 한 줄씩 읽어 큐에 넣는다.

    input()을 기다리는 동안에도 실행 루프는 계속 돌아야 한다
    (다시 온 OFFER에 응답, 30초 시간 초과 처리).
    """

    def __init__(self, auto_accept: bool = False) -> None:
        self.auto_accept = auto_accept
        self.pending: Optional[AskUser] = None
        self._lines: queue.Queue[str] = queue.Queue()
        if not auto_accept:
            threading.Thread(target=self._read_stdin, daemon=True).start()

    def _read_stdin(self) -> None:
        for line in sys.stdin:
            self._lines.put(line.strip().lower())

    def ask(self, act: AskUser) -> None:
        self.pending = act
        print(f"\n[받기] {mac_text(act.src)} 에서 파일을 보내려고 합니다: {act.name} ({size_text(act.file_size)})")
        if self.auto_accept:
            print("[받기] --yes 옵션으로 자동 수락합니다.")
        else:
            print("[받기] 받을까요? [y/N] (30초 안에 답하지 않으면 거절): ", end="", flush=True)

    def poll(self) -> Optional[tuple[int, bool]]:
        if self.pending is None:
            while not self._lines.empty():  # 질문이 없을 때 친 글자는 버린다
                self._lines.get_nowait()
            return None
        if self.auto_accept:
            answer = (self.pending.session_id, True)
        else:
            try:
                answer = (self.pending.session_id, self._lines.get_nowait() in YES)
            except queue.Empty:
                return None
        self.pending = None
        return answer

    def finished(self, f: Finished) -> None:
        if self.pending and self.pending.session_id == f.session_id:
            self.pending = None  # 시간 초과 등으로 질문이 끝남


def receive(
    transport: Transport, store: FileStore, recv_dir: str, *, auto_accept: bool = False, once: bool = False
) -> int:
    receiver = Receiver(store, transport.max_payload)
    asker = ConsoleAsker(auto_accept)
    bars: dict[int, _Progress] = {}

    def progress(r: Receiver) -> None:
        a = r.active
        assert a is not None
        bar = bars.setdefault(a.session_id, _Progress(a.offer.chunk_count, a.offer.chunk_size, a.offer.file_size))
        bar.show(a.expected, "받음")

    def on_finished(f: Finished) -> None:
        asker.finished(f)
        bar = bars.pop(f.session_id, None)
        if bar:
            bar.end()
        if f.ok:
            print(f"[받기] 완료: {os.path.join(recv_dir, f.saved_name or '')}")
        else:
            print(f"\n[받기] 실패: {f.detail} - {reason_text(f.reason)}")

    print(f"[받기] 대기 중... 저장 폴더: {os.path.abspath(recv_dir)} (Ctrl+C로 종료)")
    results = run_receive(
        receiver, transport,
        ask=asker.ask, poll_answer=asker.poll, report=print,
        on_finished=on_finished, progress=progress, once=once,
    )
    return 0 if (not once or (results and results[-1].ok)) else 1
