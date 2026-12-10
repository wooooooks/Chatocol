"""메모리 저장소: 디스크 대신 dict에 파일을 둔다 (테스트용 FileStore 구현)."""
from __future__ import annotations

import hashlib

from chatocol.core.filename import numbered_name


class MemoryStore:
    def __init__(self, files: dict[str, bytes] | None = None) -> None:
        self.files: dict[str, bytes] = dict(files or {})  # 보낼 파일 (경로 -> 내용)
        self.saved: dict[str, bytes] = {}  # 받아서 확정된 파일 (이름 -> 내용)
        self.parts: dict[str, tuple[int, dict[int, bytes]]] = {}  # 받는 중 (이름 -> 조각 크기, 조각들)
        self.writes = 0  # write_chunk 호출 횟수 (중복 쓰기 검사용)
        self.open_error: OSError | None = None  # 넣어 두면 open_part가 이 오류를 낸다
        self.write_error: OSError | None = None  # 넣어 두면 write_chunk가 이 오류를 낸다

    # --- 보내는 쪽 ---
    def file_info(self, path: str) -> tuple[int, bytes]:
        data = self.files[path]
        return len(data), hashlib.sha256(data).digest()

    def read_chunk(self, path: str, index: int, chunk_size: int) -> bytes:
        start = index * chunk_size
        return self.files[path][start : start + chunk_size]

    # --- 받는 쪽 ---
    def open_part(self, name: str, total_size: int, chunk_size: int) -> None:
        if self.open_error:
            raise self.open_error
        self.parts[name] = (chunk_size, {})

    def write_chunk(self, name: str, index: int, data: bytes) -> None:
        if self.write_error:
            raise self.write_error
        self.writes += 1
        self.parts[name][1][index] = bytes(data)

    def commit(self, name: str) -> str:
        final, n = name, 1
        while final in self.saved:
            final, n = numbered_name(name, n), n + 1
        self.saved[final] = self._joined(name)
        del self.parts[name]
        return final

    def discard(self, name: str) -> None:
        self.parts.pop(name, None)

    def _joined(self, name: str) -> bytes:
        _, chunks = self.parts[name]
        return b"".join(chunks[i] for i in sorted(chunks))


class MemoryPeers:
    """테스트용 상대 목록."""

    def __init__(self) -> None:
        self.keys: dict[bytes, bytes] = {}

    def peer_key(self, mac: bytes):
        return self.keys.get(mac)

    def trust(self, mac: bytes, public: bytes) -> None:
        self.keys[mac] = public
