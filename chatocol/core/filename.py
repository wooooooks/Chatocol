"""받은 파일 이름 검사 (명세서 6장 규칙 4, 7).

리눅스에서도 같은 규칙을 쓴다. 윈도우로 옮겨도 안전한 이름만 받는다.
"""
from __future__ import annotations

MAX_NAME_BYTES = 255

_RESERVED = {"CON", "PRN", "AUX", "NUL"}
_RESERVED |= {f"COM{i}" for i in range(1, 10)}
_RESERVED |= {f"LPT{i}" for i in range(1, 10)}
_FORBIDDEN = set('<>:"|?*')


class BadName(ValueError):
    """안전하지 않은 파일 이름. 받는 쪽은 REJECT(0x05)를 보낸다."""


def clean_name(raw: str) -> str:
    """경로를 제거하고 마지막 부분만 남긴 뒤, 위험한 이름이면 BadName."""
    name = raw.replace("\\", "/").rsplit("/", 1)[-1]

    if name in ("", ".", ".."):
        raise BadName(f"빈 이름 또는 '.', '..': {raw!r}")
    for ch in name:
        if ord(ch) < 0x20 or ord(ch) == 0x7F:
            raise BadName(f"제어 문자 포함: {raw!r}")
        if ch in _FORBIDDEN:
            raise BadName(f"허용되지 않는 문자 {ch!r}: {raw!r}")
    if name[-1] in ". ":
        raise BadName(f"끝이 점이나 공백: {raw!r}")
    # 'nul.txt', 'CON .log' 처럼 확장자나 공백이 붙어도 윈도우 예약 이름이다
    if name.split(".", 1)[0].rstrip(" ").upper() in _RESERVED:
        raise BadName(f"윈도우 예약 이름: {raw!r}")
    if len(name.encode("utf-8")) > MAX_NAME_BYTES:
        raise BadName(f"UTF-8로 {MAX_NAME_BYTES}B 초과: {raw!r}")
    return name


def numbered_name(name: str, n: int) -> str:
    """같은 이름이 있을 때 쓸 이름. 'a.txt', 1 -> 'a(1).txt' (규칙 7).

    앞에 붙은 점은 확장자가 아니다: '.bashrc' -> '.bashrc(1)'
    """
    stem, dot, ext = name.rpartition(".")
    if not stem:  # 점이 없거나 맨 앞에만 있음
        return f"{name}({n})"
    return f"{stem}({n}){dot}{ext}"
