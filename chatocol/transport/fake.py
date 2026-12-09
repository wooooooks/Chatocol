"""가짜 운반 계층: 실제 랜카드 없이 프레임을 주고받는다 (테스트용 Transport 구현).

- 이더넷처럼 46B보다 짧은 payload는 뒤에 0을 채워서 전달한다.
- 규칙(drop, mutate)으로 프레임을 잃어버리거나 바꿀 수 있다.
- 기다리지 않는다. 시간은 실행 루프(시뮬레이터)가 숫자로 관리한다.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Callable, Optional

from chatocol.core.header import DiscardFrame, Header, decode

ETHERNET_MAX_PAYLOAD = 1500
ETHERNET_MIN_PAYLOAD = 46

# (출발지, 목적지, 헤더 또는 None) -> True면 해당 처리
Rule = Callable[[bytes, bytes, Optional[Header]], bool]


@dataclass
class Delivery:
    src: bytes
    dst: bytes
    payload: bytes
    header: Optional[Header]
    dropped: bool


class FakeNetwork:
    def __init__(
        self,
        drop: Rule | None = None,
        mutate: Callable[[bytes, Optional[Header]], bytes] | None = None,
    ) -> None:
        self.drop = drop
        self.mutate = mutate
        self.queues: dict[bytes, deque[tuple[bytes, bytes]]] = {}
        self.history: list[Delivery] = []

    def attach(self, mac: bytes, max_payload: int = ETHERNET_MAX_PAYLOAD) -> "FakeTransport":
        self.queues[mac] = deque()
        return FakeTransport(self, mac, max_payload)

    def deliver(self, src: bytes, dst: bytes, payload: bytes) -> None:
        try:
            header: Optional[Header] = decode(payload)[0]
        except DiscardFrame:
            header = None
        dropped = bool(self.drop and self.drop(src, dst, header)) or dst not in self.queues
        self.history.append(Delivery(src, dst, payload, header, dropped))
        if dropped:
            return
        if self.mutate:
            payload = self.mutate(payload, header)
        if len(payload) < ETHERNET_MIN_PAYLOAD:
            payload += b"\x00" * (ETHERNET_MIN_PAYLOAD - len(payload))
        self.queues[dst].append((src, payload))

    def pending(self) -> bool:
        return any(self.queues.values())


class FakeTransport:
    def __init__(self, network: FakeNetwork, mac: bytes, max_payload: int) -> None:
        self.network = network
        self.mac = mac
        self._max_payload = max_payload

    @property
    def max_payload(self) -> int:
        return self._max_payload

    def send(self, dst_mac: bytes, payload: bytes) -> None:
        if len(payload) > self._max_payload:
            raise ValueError(f"max_payload 초과: {len(payload)}B > {self._max_payload}B")
        self.network.deliver(self.mac, dst_mac, payload)

    def recv(self, timeout: float) -> Optional[tuple[bytes, bytes]]:
        """기다리지 않는다. 쌓인 프레임이 없으면 바로 None."""
        q = self.network.queues[self.mac]
        return q.popleft() if q else None
