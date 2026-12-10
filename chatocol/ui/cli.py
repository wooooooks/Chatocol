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

from chatocol.core.actions import AskTrust, AskUser, Finished
from chatocol.core.crypto import Identity
from chatocol.core.filename import BadName, clean_name
from chatocol.core.header import Reason
from chatocol.core.ports import FileStore, PeerStore, Transport
from chatocol.core.receiver import USER_TIMEOUT, Receiver
from chatocol.core.secure import SecureReceiver, SecureSender
from chatocol.core.sender import ACCEPT_TIMEOUT, Sender

from .runner import find_peers, run_receive, run_send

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


class _Lines:
    """입력은 별도 스레드가 한 줄씩 읽어 큐에 넣는다.

    input()을 기다리는 동안에도 실행 루프는 계속 돌아야 한다.
    """

    def __init__(self) -> None:
        self._lines: queue.Queue[str] = queue.Queue()
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self) -> None:
        for line in sys.stdin:
            self._lines.put(line.strip().lower())

    def get(self) -> Optional[str]:
        try:
            return self._lines.get_nowait()
        except queue.Empty:
            return None

    def clear(self) -> None:
        while self.get() is not None:
            pass


def _print_safety(lines: tuple[str, ...], key_changed: bool) -> None:
    if key_changed:
        print("\n!!! 경고: 전에 확인한 상대의 키가 바뀌었습니다. 다른 사람이 흉내 내는 것일 수 있습니다.")
        print("!!! 상대가 Chatocol을 새로 설치한 게 아니라면 n 을 누르세요.")
    else:
        print("\n[확인] 처음 만난 상대입니다.")
    print("       상대 화면의 번호와 똑같은지 직접 보거나 말로 확인하세요.")
    for line in lines:
        print(f"           {line}")


# ----- 보내기 -----

def choose_peer(transport: Transport, peers: PeerStore) -> Optional[bytes]:
    """받기를 켜 둔 PC를 찾아 사용자가 고르게 한다."""
    print("[찾기] 받기를 켜 둔 PC를 찾는 중...")
    found = find_peers(transport)
    if not found:
        print("[찾기] 찾지 못했습니다. 확인해 주세요:")
        print("       1) 상대 PC에서 받기가 켜져 있는지")
        print("       2) 두 PC가 같은 와이파이 공유기에 붙어 있는지")
        return None
    for i, (mac, name) in enumerate(found, 1):
        known = "  (전에 연결함)" if peers.peer_key(mac) else ""
        print(f"  {i}) {name}  [{mac_text(mac)}]{known}")
    hint = " (엔터 = 1)" if len(found) == 1 else ""
    try:
        text = input(f"누구에게 보낼까요? 번호{hint}: ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return None
    if not text and len(found) == 1:
        return found[0][0]
    if text.isdigit() and 1 <= int(text) <= len(found):
        return found[int(text) - 1][0]
    print("[찾기] 취소했습니다.")
    return None


def send(
    transport: Transport, store: FileStore, path: str, to_mac: Optional[bytes],
    identity: Identity, peers: PeerStore,
) -> int:
    if not path:
        print("[보내기] 보낼 파일을 send.bat 아이콘 위에 끌어다 놓으세요.")
        return 2
    if not os.path.isfile(path):
        print(f"[보내기] 파일이 없습니다: {path}")
        return 2
    name = os.path.basename(path)
    try:
        clean_name(name)
    except BadName as e:
        print(f"[보내기] 상대가 받을 수 없는 이름입니다: {e}")
        return 2
    if to_mac is None:
        to_mac = choose_peer(transport, peers)
        if to_mac is None:
            return 1
    try:
        plain = Sender(store, path, name, to_mac, secrets.randbits(32), transport.max_payload)
    except OSError as e:
        print(f"[보내기] 파일을 읽을 수 없습니다: {e}")
        return 2
    sender = SecureSender(plain, identity, peers)
    o = sender.offer
    print(f"[보내기] {name} ({size_text(o.file_size)}, 조각 {o.chunk_count}개 x {o.chunk_size}B) -> {mac_text(to_mac)}")
    print(f"[보내기] 연결하고 상대의 수락을 기다리는 중... (최대 {ACCEPT_TIMEOUT:.0f}초, Ctrl+C로 취소)")
    lines: list[_Lines] = []  # 번호를 물어볼 때만 입력을 읽기 시작한다

    def ask_trust(act: AskTrust) -> None:
        _print_safety(act.safety, act.key_changed)
        print("번호가 같나요? [y/N]: ", end="", flush=True)
        lines.append(_Lines())

    def poll_trust() -> Optional[bool]:
        line = lines[0].get() if lines else None
        if line is None:
            return None
        lines.clear()
        return line in YES

    bar = _Progress(o.chunk_count, o.chunk_size, o.file_size)
    result = run_send(
        sender, transport, report=print, progress=lambda s: s.acked_chunks and bar.show(s.acked_chunks, "보냄"),
        ask_trust=ask_trust, poll_trust=poll_trust,
    )
    bar.end()
    if result.ok:
        secs = time.monotonic() - bar.start
        print(f"[보내기] 완료: {name} ({size_text(o.file_size)}, {secs:.1f}초)")
        return 0
    print(f"[보내기] 실패: {result.detail} - {reason_text(result.reason)}")
    return 1


# ----- 받기 -----

class ConsoleAsker:
    """수락 질문. 답을 기다리는 동안에도 실행 루프는 계속 돈다
    (다시 온 OFFER에 응답, 시간 초과 처리).

    --yes(자동 수락)여도 처음 만난 상대는 반드시 사람에게 묻는다.
    """

    def __init__(self, auto_accept: bool = False) -> None:
        self.auto_accept = auto_accept
        self.pending: Optional[AskUser] = None
        self._lines: Optional[_Lines] = None if auto_accept else _Lines()

    def ask(self, act: AskUser) -> None:
        self.pending = act
        print(f"\n[받기] {mac_text(act.src)} 에서 파일을 보내려고 합니다: {act.name} ({size_text(act.file_size)})")
        if act.safety:
            _print_safety(act.safety, act.key_changed)
            question = "번호가 같고, 파일을 받을까요?"
        elif self.auto_accept:
            print("[받기] --yes 옵션으로 자동 수락합니다.")
            return
        else:
            question = "받을까요?"
        self._lines = self._lines or _Lines()
        print(f"[받기] {question} [y/N] ({USER_TIMEOUT:.0f}초 안에 답하지 않으면 거절): ", end="", flush=True)

    def poll(self) -> Optional[tuple[int, bool]]:
        if self.pending is None:
            if self._lines:
                self._lines.clear()  # 질문이 없을 때 친 글자는 버린다
            return None
        if self.auto_accept and not self.pending.safety:
            answer = (self.pending.session_id, True)
        else:
            line = self._lines.get() if self._lines else None
            if line is None:
                return None
            answer = (self.pending.session_id, line in YES)
        self.pending = None
        return answer

    def finished(self, f: Finished) -> None:
        if self.pending and self.pending.session_id == f.session_id:
            self.pending = None  # 시간 초과 등으로 질문이 끝남


def receive(
    transport: Transport, store: FileStore, recv_dir: str, identity: Identity, peers: PeerStore,
    *, auto_accept: bool = False, once: bool = False, name: str = "",
) -> int:
    receiver = SecureReceiver(Receiver(store, transport.max_payload), identity, peers, name=name)
    asker = ConsoleAsker(auto_accept)
    bars: dict[int, _Progress] = {}

    def progress(r: SecureReceiver) -> None:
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

    if name:
        print(f"[받기] 이 PC 이름: {name} (보내는 쪽 목록에 이렇게 보입니다)")
    print(f"[받기] 대기 중... 저장 폴더: {os.path.abspath(recv_dir)} (Ctrl+C로 종료)")
    results = run_receive(
        receiver, transport,
        ask=asker.ask, poll_answer=asker.poll, report=print,
        on_finished=on_finished, progress=progress, once=once,
    )
    return 0 if (not once or (results and results[-1].ok)) else 1
