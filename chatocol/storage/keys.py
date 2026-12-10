"""신원 키와 확인한 상대 목록을 사용자 폴더(.chatocol)에 보관한다 (명세서 9-6).

프로젝트 폴더에 두지 않는다 (실수로 GitHub에 올라가지 않게).
파일이 깨졌으면 조용히 새로 만들지 않고 오류를 낸다. 새로 만들면
"상대 키가 바뀜" 경고가 사라지거나 내 신원이 몰래 바뀌기 때문이다.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Optional

KEY_LEN = 32


class KeyStore:
    def __init__(self, folder: Optional[str] = None) -> None:
        self.folder = Path(folder) if folder else Path.home() / ".chatocol"
        self._identity = self.folder / "identity.key"
        self._peers = self.folder / "peers.json"

    def load_or_create_identity(self, generate) -> bytes:
        """저장된 개인 키(32B)를 읽는다. 없으면 generate()로 만들어 저장한다."""
        if not self._identity.exists():
            self.folder.mkdir(parents=True, exist_ok=True)
            # 이미 있으면 실패(O_EXCL), 리눅스에서는 나만 읽을 수 있게(0600)
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
            fd = os.open(self._identity, flags, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(generate())
        data = self._identity.read_bytes()
        if len(data) != KEY_LEN:
            raise ValueError(f"신원 키 파일이 손상됨: {self._identity}")
        return data

    def peer_key(self, mac: bytes) -> Optional[bytes]:
        """이 MAC으로 전에 확인한 상대의 신원 공개키. 처음이면 None."""
        value = self._load_peers().get(mac.hex())
        return bytes.fromhex(value) if value else None

    def trust(self, mac: bytes, public: bytes) -> None:
        """사용자가 번호를 확인한 상대를 저장한다."""
        peers = self._load_peers()
        peers[mac.hex()] = public.hex()
        self.folder.mkdir(parents=True, exist_ok=True)
        temp = self._peers.with_suffix(".tmp")
        temp.write_text(json.dumps(peers, indent=2), encoding="utf-8")
        os.replace(temp, self._peers)

    def _load_peers(self) -> dict[str, str]:
        if not self._peers.exists():
            return {}
        try:
            peers = json.loads(self._peers.read_text(encoding="utf-8"))
            if not isinstance(peers, dict):
                raise ValueError
        except ValueError:
            raise ValueError(f"상대 목록 파일이 손상됨: {self._peers}") from None
        return peers
