@echo off
cd /d "%~dp0"
.venv\Scripts\python.exe -m pip install pyinstaller
set ICON=
if exist assets\chatocol.ico set ICON=--icon "%~dp0assets\chatocol.ico"
.venv\Scripts\python.exe -m PyInstaller --noconfirm --clean --onefile --windowed --name Chatocol %ICON% --paths "%~dp0." --add-data "%~dp0chatocol\ui\chat_window.html;chatocol\ui" --specpath build scripts\app_entry.py
if errorlevel 1 (echo. & echo FAILED) else (echo. & echo OK - dist\Chatocol.exe)
