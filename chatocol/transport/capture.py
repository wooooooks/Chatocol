"""관찰창용 캡처: 이 PC가 주고받는 Chatocol 프레임을 그대로 모은다.

보내고 받는 운반 계층(npcap.py)과 달리 내가 보낸 프레임도 담는다.
남들끼리 주고받는 프레임은 버린다.
"""
from __future__ import annotations

import queue
import threading
from typing import Optional

from .npcap import BROADCAST, ETHERTYPE, find_iface, mac_bytes


def default_mac() -> str:
    """인터넷에 연결된 기본 어댑터의 MAC."""
    from scapy.all import conf

    mac = str(getattr(conf.iface, "mac", "") or "")
    if not mac:
        raise RuntimeError("기본 어댑터를 찾지 못했습니다. --mac 으로 지정하세요.")
    return mac


class NpcapCapture:
    def __init__(self, mac: Optional[str] = None) -> None:
        from scapy.all import AsyncSniffer, conf

        if not conf.use_pcap:
            raise RuntimeError("Npcap을 찾을 수 없습니다. Npcap을 설치하세요.")
        self.mac = mac_bytes(mac or default_mac())
        self._queue: queue.Queue[tuple[float, bytes]] = queue.Queue()
        started = threading.Event()
        self._sniffer = AsyncSniffer(
            iface=find_iface(self.mac),
            filter=f"ether proto 0x{ETHERTYPE:04x}",
            prn=self._on_packet,
            store=False,
            started_callback=started.set,
        )
        self._sniffer.start()
        if not started.wait(timeout=5.0):
            raise RuntimeError("패킷 캡처를 시작하지 못했습니다 (Npcap 설치·권한 확인).")

    def poll(self, limit: int = 500) -> list[tuple[float, bytes]]:
        """지금까지 모인 (시각, 프레임)을 최대 limit개 꺼낸다."""
        out = []
        while len(out) < limit:
            try:
                out.append(self._queue.get_nowait())
            except queue.Empty:
                break
        return out

    def close(self) -> None:
        self._sniffer.stop()

    def _on_packet(self, pkt) -> None:
        raw = bytes(pkt)
        if len(raw) < 14 or int.from_bytes(raw[12:14], "big") != ETHERTYPE:
            return
        dst, src = raw[0:6], raw[6:12]
        if self.mac in (src, dst) or dst == BROADCAST:
            self._queue.put((float(pkt.time), raw))
