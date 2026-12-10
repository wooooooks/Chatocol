"""화면 설정을 사용자 폴더(.chatocol/settings.json)에 보관한다.

키와 달리 잃어버려도 괜찮은 값이라, 파일이 깨졌으면 기본값을 쓴다.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

THEMES = ("auto", "light", "dark")


class Settings:
    def __init__(self, folder: Optional[str] = None) -> None:
        self.folder = Path(folder) if folder else Path.home() / ".chatocol"
        self._file = self.folder / "settings.json"

    def theme(self) -> str:
        value = self._load().get("theme")
        return value if value in THEMES else "auto"

    def set_theme(self, theme: str) -> None:
        if theme in THEMES:
            self._save("theme", theme)

    def name(self) -> str:
        """사용자가 정한 이름. 정한 적 없으면 ""."""
        value = self._load().get("name")
        return value if isinstance(value, str) else ""

    def set_name(self, name: str) -> None:
        self._save("name", name)

    def recv_dir(self) -> str:
        """받은 파일을 저장할 폴더. 정한 적 없으면 ""."""
        value = self._load().get("recv_dir")
        return value if isinstance(value, str) else ""

    def set_recv_dir(self, path: str) -> None:
        self._save("recv_dir", path)

    def sound(self) -> bool:
        """새 메시지 알림 소리. 끈 적 없으면 켜짐."""
        return self._load().get("sound") is not False

    def set_sound(self, on: bool) -> None:
        self._save("sound", on)

    def connection(self) -> str:
        """연결 방식: "auto"(기본), "direct"(Npcap), "udp"."""
        value = self._load().get("connection")
        return value if value in ("direct", "udp") else "auto"

    def set_connection(self, mode: str) -> None:
        self._save("connection", mode)

    def read_receipts(self) -> bool:
        """내가 읽은 것을 상대에게 알릴지. 끈 적 없으면 알린다."""
        return self._load().get("read_receipts") is not False

    def set_read_receipts(self, on: bool) -> None:
        self._save("read_receipts", on)

    def _load(self) -> dict:
        try:
            data = json.loads(self._file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def _save(self, key: str, value: str | bool) -> None:
        data = self._load()
        data[key] = value
        try:
            self.folder.mkdir(parents=True, exist_ok=True)
            self._file.write_text(json.dumps(data), encoding="utf-8")
        except OSError:
            pass  # 저장 못 해도 대화에는 지장이 없다
