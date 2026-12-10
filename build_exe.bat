@echo off
cd /d "%~dp0"
.venv\Scripts\python.exe -m pip install pyinstaller
.venv\Scripts\python.exe -m PyInstaller --noconfirm --clean --onefile --windowed --name Chatocol --icon "%~dp0chatocol\ui\chatocol.ico" --add-data "%~dp0chatocol\ui\chatocol.ico;chatocol\ui" --paths "%~dp0." --add-data "%~dp0chatocol\ui\chat_window.html;chatocol\ui" --specpath build scripts\app_entry.py
if errorlevel 1 (echo. & echo FAILED) else (echo. & echo OK - dist\Chatocol.exe)
