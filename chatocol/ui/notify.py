"""새 메시지 알림: 창을 안 보고 있으면 작업표시줄을 깜빡이고, 켜 두었으면 소리도 낸다 (윈도우)."""
from __future__ import annotations

import sys

FLASH_TASKBAR = 0x2
FLASH_UNTIL_SEEN = 0xC  # 창을 앞으로 가져올 때까지


def set_icon(window_title: str, ico_path: str) -> bool:
    """창과 작업표시줄의 아이콘을 바꾼다 (파이썬으로 켜도 파이썬 아이콘이 안 보이게)."""
    if sys.platform != "win32":
        return False
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.WinDLL("user32")
    user32.FindWindowW.restype = wintypes.HWND
    user32.LoadImageW.restype = wintypes.HANDLE
    user32.SendMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.HANDLE]
    hwnd = user32.FindWindowW(None, window_title)
    if not hwnd:
        return False
    done = False
    for which, size in ((0, 16), (1, 32)):  # 작은 것(제목줄), 큰 것(작업표시줄)
        icon = user32.LoadImageW(None, ico_path, 1, size, size, 0x10)  # 파일에서 아이콘 읽기
        if icon:
            user32.SendMessageW(hwnd, 0x80, which, icon)  # WM_SETICON
            done = True
    return done


def own_taskbar_group() -> None:
    """작업표시줄에서 파이썬과 묶이지 않고 Chatocol로 따로 보이게. 창을 만들기 전에 부른다."""
    if sys.platform == "win32":
        import ctypes

        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("Chatocol.Messenger")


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
