"""이더넷 운반 계층 (윈도우 Npcap, scapy 사용).

- 보내기: 한 번 열어 둔 L2 소켓으로 보낸다 (sendp를 매번 부르면 느림).
- 받기: 백그라운드 스니퍼가 EtherType 0x88B5 프레임만 골라 큐에 넣는다.
  내가 보낸 프레임(캡처에 다시 잡힘)과 남에게 가는 프레임은 버린다.
- 리눅스에서도 scapy로 동작은 하지만, 리눅스 전용 운반 계층(AF_PACKET)은 5단계에서 따로 만든다.
"""
from __future__ import annotations

import queue
import threading
from typing import Optional

ETHERTYPE = 0x88B5
ETHERNET_MAX_PAYLOAD = 1500
ETHERNET_MIN_FRAME = 60  # FCS 제외 (헤더 14 + payload 46)
BROADCAST = b"\xff" * 6

# 같은 MAC으로 여러 개 보이는 가상·필터 어댑터를 거르는 단어
_NOT_REAL = ("virtual", "miniport", "filter", "scheduler", "loopback", "wi-fi direct")


def mac_bytes(mac: str) -> bytes:
    """'02-00-00-00-00-0B', '02:00:00:00:00:0b' 모두 받는다."""
    try:
        raw = bytes.fromhex(mac.replace("-", "").replace(":", ""))
    except ValueError:
        raw = b""
    if len(raw) != 6:
        raise ValueError(f"MAC 주소 형식이 아님: {mac!r} (예: 02-00-00-00-00-0B)")
    return raw


def mac_str(mac: bytes) -> str:
    return ":".join(f"{b:02x}" for b in mac)


def _is_real(iface) -> bool:
    text = f"{getattr(iface, 'description', '')} {getattr(iface, 'name', '')}".lower()
    return not any(word in text for word in _NOT_REAL)


def list_adapters() -> list[tuple[str, str, bool]]:
    """(MAC, 설명, 실제 어댑터 여부) 목록."""
    from scapy.all import conf

    out = []
    for i in conf.ifaces.values():
        mac = str(getattr(i, "mac", "") or "").lower().replace("-", ":")
        out.append((mac, str(getattr(i, "description", "")), _is_real(i)))
    return out


def find_iface(mac: bytes):
    from scapy.all import conf

    want = mac_str(mac)
    found = [
        i
        for i in conf.ifaces.values()
        if str(getattr(i, "mac", "") or "").lower().replace("-", ":") == want and _is_real(i)
    ]
    if len(found) != 1:
        raise RuntimeError(
            f"MAC {want} 에 맞는 실제 어댑터가 {len(found)}개입니다. "
            "`python -m chatocol list` 로 목록을 확인하세요."
        )
    return found[0]


class NpcapTransport:
    def __init__(self, mac: str, on_frame=None) -> None:
        """on_frame(src, payload, 모두에게 보낸 것인지)를 주면 받은 것을 큐 대신 거기로 넘긴다."""
        self.mac = mac_bytes(mac)
        from scapy.all import AsyncSniffer, conf

        if not conf.use_pcap:
            raise RuntimeError("Npcap을 찾을 수 없습니다. Npcap을 설치하세요 (WinPcap API 호환 모드 체크).")
        self.iface = find_iface(self.mac)
        self._queue: queue.Queue[tuple[bytes, bytes]] = queue.Queue()
        self._on_frame = on_frame or (lambda src, payload, broadcast: self._queue.put((src, payload)))
        self._sock = conf.L2socket(iface=self.iface)
        started = threading.Event()
        self._sniffer = AsyncSniffer(
            iface=self.iface,
            filter=f"ether proto 0x{ETHERTYPE:04x}",
            prn=self._on_packet,
            store=False,
            started_callback=started.set,
        )
        self._sniffer.start()
        # 캡처가 실제로 시작되기 전에 온 프레임은 놓치므로 준비될 때까지 기다린다
        if not started.wait(timeout=5.0):
            self.close()
            raise RuntimeError("패킷 캡처를 시작하지 못했습니다 (Npcap 설치·권한 확인).")

    @property
    def max_payload(self) -> int:
        return ETHERNET_MAX_PAYLOAD

    def send(self, dst_mac: bytes, payload: bytes) -> None:
        from scapy.all import Raw

        if len(payload) > ETHERNET_MAX_PAYLOAD:
            raise ValueError(f"max_payload 초과: {len(payload)}B")
        frame = dst_mac + self.mac + ETHERTYPE.to_bytes(2, "big") + payload
        if len(frame) < ETHERNET_MIN_FRAME:  # 드라이버에 맡기지 않고 직접 0으로 채움
            frame += b"\x00" * (ETHERNET_MIN_FRAME - len(frame))
        self._sock.send(Raw(frame))

    def recv(self, timeout: float) -> Optional[tuple[bytes, bytes]]:
        try:
            return self._queue.get(timeout=max(0.0, timeout))
        except queue.Empty:
            return None

    def close(self) -> None:
        try:
            self._sniffer.stop()
        finally:
            self._sock.close()

    def _on_packet(self, pkt) -> None:
        raw = bytes(pkt)
        if len(raw) < 14 or int.from_bytes(raw[12:14], "big") != ETHERTYPE:
            return
        dst, src = raw[0:6], raw[6:12]
        if src == self.mac:  # 내가 보낸 프레임이 캡처에 다시 잡힌 것
            return
        if dst != self.mac and dst != BROADCAST:
            return
        self._on_frame(src, raw[14:], dst == BROADCAST)
