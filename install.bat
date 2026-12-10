@echo off
cd /d "%~dp0"
.venv\Scripts\python.exe -m pip install -r requirements.txt
if errorlevel 1 (echo. & echo FAILED) else (echo. & echo OK - now run messenger.bat)
pause
