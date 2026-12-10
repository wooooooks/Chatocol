"""UDP 운반 계층. Npcap 없이 윈도우 기본 기능만으로 보낸다. (명세서 12장)

UDP 데이터 = 이더넷 프레임과 같은 모양: 받는 MAC 6B + 보내는 MAC 6B + 0x88B5 + Chatocol.
MAC은 여기서는 상대를 구별하는 이름표이고, 실제 배달 주소(IP)는 받은 것에서 배운다.

안전장치 (공유기 안에서만 대화):
- 내 네트워크와 같은 대역에서 온 것만 받는다.
- TTL 1로 보내서 공유기를 넘지 못한다.
"""
from __future__ import annotations

import ctypes
import ipaddress
import select
import socket
import struct
import threading
import time
import uuid
from typing import Callable, Optional

PORT = 34997  # 0x88B5
MAGIC = b"\x88\xb5"
UDP_MAX_PAYLOAD = 1472 - 14  # 이더넷 한 장에 담겨 쪼개지지 않는 크기
BROADCAST = b"\xff" * 6
REFRESH = 10.0  # 내 IP가 바뀌었는지 다시 보는 간격 (와이파이를 옮긴 경우)


def _ip_table() -> list[tuple[int, str, str]]:
    """윈도우의 내 IPv4 주소 목록: (어댑터 번호, IP, 서브넷 마스크)."""
    api = ctypes.windll.iphlpapi
    size = ctypes.c_ulong(0)
    api.GetIpAddrTable(None, ctypes.byref(size), False)
    buf = ctypes.create_string_buffer(size.value)
    if api.GetIpAddrTable(buf, ctypes.byref(size), False):
        return []
    out = []
    for n in range(struct.unpack_from("<I", buf, 0)[0]):
        base = 4 + n * 24  # 한 줄 24바이트: 주소, 어댑터 번호, 마스크, ...
        ip = socket.inet_ntoa(buf.raw[base:base + 4])
        index = struct.unpack_from("<I", buf, base + 4)[0]
        mask = socket.inet_ntoa(buf.raw[base + 8:base + 12])
        out.append((index, ip, mask))
    return out


def local_networks() -> list[ipaddress.IPv4Interface]:
    try:
        table = _ip_table()
    except (AttributeError, OSError):
        return []
    found = []
    for _, ip, mask in table:
        if ip != "0.0.0.0" and not ip.startswith("127.") and mask != "0.0.0.0":
            found.append(ipaddress.IPv4Interface(f"{ip}/{mask}"))
    return found


def default_mac_without_npcap() -> bytes:
    """바깥으로 나가는 어댑터의 MAC. 못 찾으면 파이썬이 알려 주는 값."""
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.connect(("192.0.2.1", 9))  # 실제로 보내지 않는다. 어느 IP로 나갈지만 정해진다
            mine = probe.getsockname()[0]
        finally:
            probe.close()
        index = next(i for i, ip, _ in _ip_table() if ip == mine)
        row = ctypes.create_string_buffer(860)  # MIB_IFROW
        struct.pack_into("<I", row, 512, index)
        if not ctypes.windll.iphlpapi.GetIfEntry(row) and struct.unpack_from("<I", row, 528)[0] == 6:
            return row.raw[532:538]
    except (AttributeError, OSError, StopIteration):
        pass
    return uuid.getnode().to_bytes(6, "big")


class UdpTransport:
    def __init__(
        self,
        mac: bytes,
        on_frame: Callable[[bytes, bytes, bool], None],
        record: Callable[[bytes], None] = lambda frame: None,
        port: int = PORT,
        peer_port: Optional[int] = None,
        networks: Callable[[], list] = local_networks,
    ) -> None:
        self.mac = mac
        self._on_frame = on_frame
        self._record = record  # 패킷 분석용: 주고받은 것을 그대로 넘긴다
        self._peer_port = peer_port or port
        self._find_networks = networks
        self._networks = networks()
        self._looked = time.monotonic()
        self._addresses: dict[bytes, str] = {}  # MAC → IP (받아 본 상대)
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            self._sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 1)
            self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
            self._sock.bind(("0.0.0.0", port))
        except OSError:
            self._sock.close()
            raise
        self._closed = threading.Event()
        self._thread = threading.Thread(target=self._read, daemon=True)
        self._thread.start()

    @property
    def max_payload(self) -> int:
        return UDP_MAX_PAYLOAD

    def send(self, dst_mac: bytes, payload: bytes) -> None:
        if len(payload) > UDP_MAX_PAYLOAD:
            raise ValueError(f"max_payload 초과: {len(payload)}B")
        frame = dst_mac + self.mac + MAGIC + payload
        known = self._addresses.get(dst_mac)
        targets = [known] if known else [str(n.network.broadcast_address) for n in self._current()]
        sent = False
        for ip in targets:
            try:
                self._sock.sendto(frame, (ip, self._peer_port))
                sent = True
            except OSError:
                pass  # 꺼진 어댑터 등. 다시 보내기는 프로토콜이 한다
        if sent:
            self._record(frame)

    def close(self) -> None:
        self._closed.set()
        self._thread.join(timeout=1.0)
        self._sock.close()

    def _current(self) -> list:
        now = time.monotonic()
        if now - self._looked >= REFRESH:
            self._networks, self._looked = self._find_networks(), now
        return self._networks

    def _read(self) -> None:
        while not self._closed.is_set():
            try:
                if not select.select([self._sock], [], [], 0.2)[0]:
                    continue
                data, (ip, _) = self._sock.recvfrom(2048)
            except OSError:  # 윈도우는 상대가 꺼져 있으면 여기서 오류를 낸다
                continue
            self._receive(data, ip)

    def _receive(self, data: bytes, ip: str) -> None:
        if len(data) < 14 or data[12:14] != MAGIC:
            return
        dst, src = data[0:6], data[6:12]
        if src == self.mac or (dst != self.mac and dst != BROADCAST):
            return
        address = ipaddress.IPv4Address(ip)
        if not any(address in n.network for n in self._current()):
            return  # 다른 네트워크에서 온 것
        self._addresses[src] = ip
        self._record(data)
        self._on_frame(src, data[14:], dst == BROADCAST)
