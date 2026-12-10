"""Chatocol.exe의 시작점 (build_exe.bat이 이 파일로 exe를 만든다)."""
import os
import sys

from chatocol.main import main

if getattr(sys, "frozen", False):
    # 바로가기로 켜도 받은 파일 폴더가 exe 옆에 생기게
    os.chdir(os.path.dirname(sys.executable))
# 까만 창이 없는 프로그램이라 print할 곳이 없다
if sys.stdout is None:
    sys.stdout = open(os.devnull, "w", encoding="utf-8")
if sys.stderr is None:
    sys.stderr = open(os.devnull, "w", encoding="utf-8")

sys.exit(main(["app"]))
