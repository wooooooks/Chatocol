"""두 가지 길(직접 = Npcap, UDP)을 하나로 묶는다. (명세서 12장)

자동 모드:
- 모두에게 보내는 것(상대 찾기)은 두 길 모두로 보낸다.
- 한 상대에게는, 그 상대가 마지막으로 나에게(1:1) 보내 온 길로 보낸다. 그 길은 통한다는 뜻이다.
  아직 없으면 UDP로 소식을 들었으면 UDP, 아니면 직접 방식.
- 같은 것을 다시 보내야 하면(답이 없었다는 뜻) 두 길 모두로 보낸다. 고른 길을 맨 나중에 보내서
  상대도 같은 길을 따라오게 한다.
"""
from __future__ import annotations

import queue
import time
from typing import Callable, Optional

from .udp import BROADCAST, UDP_MAX_PAYLOAD, UdpTransport, default_mac_without_npcap

DIRECT, UDP, AUTO = "direct", "udp", "auto"
MODES = (AUTO, DIRECT, UDP)
REPEAT_WITHIN = 5.0
_REMEMBER = 2000  # 다시 보내기를 알아보려고 기억하는 개수


class AutoTransport:
    def __init__(self, mac: bytes, mode: str = AUTO, clock: Callable[[], float] = time.monotonic) -> None:
        self.mac = mac
        self.mode = mode if mode in MODES else AUTO
        self.clock = clock
        self.paths: dict = {}  # 이름 → 운반 계층
        self.frames: queue.Queue = queue.Queue(maxsize=5000)  # 패킷 분석용 (UDP로 오간 것)
        self._inbox: queue.Queue = queue.Queue()
        self._heard: dict[bytes, set] = {}  # 상대 → 소식을 들은 길
        self._used: dict[bytes, str] = {}  # 상대 → 마지막으로 나에게 1:1로 보내 온 길
        self._sent: dict[tuple[bytes, bytes], float] = {}

    def add(self, name: str, open_path: Callable) -> None:
        """open_path(on_frame) 로 길 하나를 연다. 실패하면 예외가 그대로 나간다.

        길은 받은 것을 on_frame(보낸 MAC, 내용, 모두에게 보낸 것인지) 로 넘긴다.
        """
        def on_frame(src, payload, broadcast=False):
            self._inbox.put((name, src, payload, broadcast))

        self.paths[name] = open_path(on_frame)

    @property
    def max_payload(self) -> int:
        return UDP_MAX_PAYLOAD  # 어느 길로 가도 담기는 크기

    @property
    def has_direct(self) -> bool:
        return DIRECT in self.paths

    def record(self, frame: bytes) -> None:
        try:
            self.frames.put_nowait((time.time(), frame))
        except queue.Full:
            pass  # 분석 화면이 안 가져가면 버린다

    def _allowed(self) -> list[str]:
        """지금 설정에서 쓰는 길. 고른 길이 없는 PC라면 있는 길을 쓴다."""
        if self.mode in self.paths:
            return [self.mode]
        return list(self.paths)

    def send(self, dst_mac: bytes, payload: bytes) -> None:
        names = self._allowed()
        if len(names) > 1 and dst_mac != BROADCAST:
            best = self._best(dst_mac)
            if best:
                if self._repeated(dst_mac, payload):
                    names = [n for n in names if n != best] + [best]
                else:
                    names = [best]
        failure = None
        for name in names:
            try:
                self.paths[name].send(dst_mac, payload)
            except OSError as e:
                failure = e
            else:
                failure = False
        if failure:  # 모든 길이 실패
            raise failure

    def _best(self, dst: bytes) -> Optional[str]:
        if dst in self._used:
            return self._used[dst]
        heard = self._heard.get(dst, ())
        return next((n for n in (UDP, DIRECT) if n in heard), None)

    def _repeated(self, dst: bytes, payload: bytes) -> bool:
        now = self.clock()
        last = self._sent.pop((dst, payload), None)
        self._sent[(dst, payload)] = now
        if len(self._sent) > _REMEMBER:
            del self._sent[next(iter(self._sent))]
        return last is not None and now - last < REPEAT_WITHIN

    def recv(self, timeout: float) -> Optional[tuple[bytes, bytes]]:
        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            try:
                name, src, payload, broadcast = self._inbox.get(timeout=max(0.0, deadline - time.monotonic()))
            except queue.Empty:
                return None
            if name in self._allowed():
                self._heard.setdefault(src, set()).add(name)
                if not broadcast:
                    self._used[src] = name
                return src, payload

    def close(self) -> None:
        for path in self.paths.values():
            path.close()


class MergedCapture:
    """패킷 분석용: Npcap 캡처(있으면)와 UDP로 오간 것을 합쳐서 준다."""

    def __init__(self, transport: AutoTransport, direct=None) -> None:
        self.mac = transport.mac
        self._transport = transport
        self._direct = direct

    def poll(self, limit: int = 500) -> list[tuple[float, bytes]]:
        out = self._direct.poll(limit) if self._direct else []
        while len(out) < limit:
            try:
                out.append(self._transport.frames.get_nowait())
            except queue.Empty:
                break
        return sorted(out, key=lambda item: item[0])

    def close(self) -> None:
        if self._direct:
            self._direct.close()


def open_transport(mac: Optional[str], mode: str = AUTO) -> AutoTransport:
    """이 PC에서 되는 길을 모두 연다. 하나도 안 되면 RuntimeError."""
    from .npcap import NpcapTransport, mac_bytes

    if mac:
        mine = mac_bytes(mac)
    else:
        try:
            from .capture import default_mac

            mine = mac_bytes(default_mac())
        except Exception:  # Npcap이 없으면 scapy가 여러 가지로 실패한다
            mine = default_mac_without_npcap()
    both = AutoTransport(mine, mode)
    problems = []

    def open_direct(on_frame):
        text = ":".join(f"{b:02x}" for b in mine)
        return NpcapTransport(text, on_frame=on_frame)

    for name, opener in (
        (DIRECT, open_direct),
        (UDP, lambda on_frame: UdpTransport(mine, on_frame, record=both.record)),
    ):
        try:
            both.add(name, opener)
        except Exception as e:
            problems.append(str(e))
    if not both.paths:
        raise RuntimeError("연결할 방법이 없습니다.\n" + "\n".join(problems))
    return both
