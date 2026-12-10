"""새 메시지 알림: 창을 안 보고 있으면 작업표시줄을 깜빡이고, 켜 두었으면 소리도 낸다 (윈도우)."""
from __future__ import annotations

import sys

FLASH_TASKBAR = 0x2
FLASH_UNTIL_SEEN = 0xC  # 창을 앞으로 가져올 때까지


def alert(window_title: str, sound: bool = True) -> bool:
    """알렸으면 True. 창을 보고 있으면 아무것도 하지 않는다."""
    if sys.platform != "win32":
        return False
    import ctypes
    import winsound
    from ctypes import wintypes

    class FlashInfo(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.UINT), ("hwnd", wintypes.HWND), ("dwFlags", wintypes.DWORD),
                    ("uCount", wintypes.UINT), ("dwTimeout", wintypes.DWORD)]

    user32 = ctypes.WinDLL("user32")  # 따로 불러서 다른 곳의 설정과 섞이지 않게
    user32.FindWindowW.restype = wintypes.HWND
    user32.GetForegroundWindow.restype = wintypes.HWND
    hwnd = user32.FindWindowW(None, window_title)
    if not hwnd or user32.GetForegroundWindow() == hwnd:
        return False
    info = FlashInfo(ctypes.sizeof(FlashInfo), hwnd, FLASH_TASKBAR | FLASH_UNTIL_SEEN, 0, 0)
    user32.FlashWindowEx(ctypes.byref(info))
    if sound:
        winsound.MessageBeep(winsound.MB_ICONASTERISK)
    return True
