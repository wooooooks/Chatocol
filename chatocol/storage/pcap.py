"""캡처한 프레임을 .pcap 파일로 저장한다 (Wireshark 등에서 열 수 있는 표준 형식).

암호화 전에는 보낸 파일의 내용이 그대로 담기므로 남에게 넘길 때 주의한다.
"""
from __future__ import annotations

import struct
from typing import Iterable

_FILE_HEADER = struct.Struct("<IHHiIII")
_RECORD = struct.Struct("<IIII")
LINKTYPE_ETHERNET = 1


def write_pcap(path: str, frames: Iterable[tuple[float, bytes]]) -> int:
    """(시각, 프레임) 목록을 저장하고 저장한 개수를 돌려준다."""
    count = 0
    with open(path, "wb") as f:
        f.write(_FILE_HEADER.pack(0xA1B2C3D4, 2, 4, 0, 0, 65535, LINKTYPE_ETHERNET))
        for time, raw in frames:
            seconds = int(time)
            micro = min(999_999, int((time - seconds) * 1_000_000))
            f.write(_RECORD.pack(seconds, micro, len(raw), len(raw)))
            f.write(raw)
            count += 1
    return count
