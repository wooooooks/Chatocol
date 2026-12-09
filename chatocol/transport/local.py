"""로컬 연결: 같은 프로세스의 두 스레드가 진짜 시간으로 프레임을 주고받는다.

랜카드 없이 실행 루프(ui/runner.py)와 디스크 저장소를 끝까지 시험할 때 쓴다.
fake.py와 달리 recv가 실제로 timeout만큼 기다린다.
"""
from __future__ import annotations

import queue
import threading
from typing import Callable, Optional

ETHERNET_MAX_PAYLOAD = 1500


class LocalLink:
    """두 끝점을 잇는 선. drop(src, dst, payload) 가 True면 그 프레임을 잃어버린다."""

    def __init__(self, drop: Callable[[bytes, bytes, bytes], bool] | None = None) -> None:
        self.drop = drop
        self._queues: dict[bytes, queue.Queue[tuple[bytes, bytes]]] = {}
        self._lock = threading.Lock()

    def attach(self, mac: bytes, max_payload: int = ETHERNET_MAX_PAYLOAD) -> "LocalTransport":
        self._queues[mac] = queue.Queue()
        return LocalTransport(self, mac, max_payload)

    def deliver(self, src: bytes, dst: bytes, payload: bytes) -> None:
        with self._lock:
            if self.drop and self.drop(src, dst, payload):
                return
        if dst in self._queues:
            self._queues[dst].put((src, payload))


class LocalTransport:
    def __init__(self, link: LocalLink, mac: bytes, max_payload: int) -> None:
        self.link = link
        self.mac = mac
        self._max_payload = max_payload

    @property
    def max_payload(self) -> int:
        return self._max_payload

    def send(self, dst_mac: bytes, payload: bytes) -> None:
        if len(payload) > self._max_payload:
            raise ValueError(f"max_payload 초과: {len(payload)}B")
        self.link.deliver(self.mac, dst_mac, payload)

    def recv(self, timeout: float) -> Optional[tuple[bytes, bytes]]:
        try:
            return self.link._queues[self.mac].get(timeout=max(0.0, timeout))
        except queue.Empty:
            return None

    def close(self) -> None:
        pass
