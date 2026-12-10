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
        try:
            value = json.loads(self._file.read_text(encoding="utf-8"))["theme"]
        except (OSError, ValueError, KeyError, TypeError):
            return "auto"
        return value if value in THEMES else "auto"

    def set_theme(self, theme: str) -> None:
        if theme not in THEMES:
            return
        try:
            self.folder.mkdir(parents=True, exist_ok=True)
            self._file.write_text(json.dumps({"theme": theme}), encoding="utf-8")
        except OSError:
            pass  # 저장 못 해도 대화에는 지장이 없다
