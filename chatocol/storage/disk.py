"""디스크 저장소: 실제 폴더에 파일을 저장하는 FileStore 구현 (명세서 6장 규칙 5, 7)."""
from __future__ import annotations

import errno
import hashlib
import os
import shutil
from pathlib import Path
from typing import BinaryIO

from chatocol.core.filename import numbered_name

HASH_BLOCK = 1 << 20  # 1MB씩 읽어서 해시


class DiskStore:
    def __init__(self, recv_dir: str | os.PathLike = ".") -> None:
        self.dir = Path(recv_dir)
        self._reading: tuple[str, BinaryIO] | None = None  # 보내는 파일 (경로, 열린 파일)
        self._parts: dict[str, tuple[BinaryIO, int]] = {}  # 받는 중 (이름 -> 파일, 조각 크기)

    def set_dir(self, recv_dir: str | os.PathLike) -> None:
        """받은 파일을 저장할 폴더를 바꾼다. 받는 중에는 부르지 않는다."""
        self.dir = Path(recv_dir)

    # --- 보내는 쪽 ---
    def file_info(self, path: str) -> tuple[int, bytes]:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while block := f.read(HASH_BLOCK):
                h.update(block)
        return os.path.getsize(path), h.digest()

    def read_chunk(self, path: str, index: int, chunk_size: int) -> bytes:
        if self._reading is None or self._reading[0] != path:
            self._close_reading()
            self._reading = (path, open(path, "rb"))
        f = self._reading[1]
        f.seek(index * chunk_size)
        return f.read(chunk_size)

    # --- 받는 쪽 ---
    def open_part(self, name: str, total_size: int, chunk_size: int) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        free = shutil.disk_usage(self.dir).free
        if total_size > free:
            raise OSError(errno.ENOSPC, f"여유 공간 부족: 필요 {total_size}B, 남은 {free}B")
        self.discard(name)
        self._parts[name] = (open(self._part_path(name), "w+b"), chunk_size)

    def write_chunk(self, name: str, index: int, data: bytes) -> None:
        f, chunk_size = self._parts[name]
        f.seek(index * chunk_size)
        f.write(data)

    def commit(self, name: str) -> str:
        f, _ = self._parts.pop(name)
        f.flush()
        os.fsync(f.fileno())
        f.close()
        final, n = name, 1
        while True:
            target = self.dir / final
            if not target.exists():
                try:
                    # 윈도우는 대상이 있으면 FileExistsError (그 사이 생긴 경우)
                    os.rename(self._part_path(name), target)
                    return final
                except FileExistsError:
                    pass
            final, n = numbered_name(name, n), n + 1

    def discard(self, name: str) -> None:
        entry = self._parts.pop(name, None)
        if entry:
            entry[0].close()
        self._part_path(name).unlink(missing_ok=True)

    def close(self) -> None:
        self._close_reading()
        for name in list(self._parts):
            self.discard(name)

    def _part_path(self, name: str) -> Path:
        return self.dir / f"{name}.part"

    def _close_reading(self) -> None:
        if self._reading:
            self._reading[1].close()
            self._reading = None
