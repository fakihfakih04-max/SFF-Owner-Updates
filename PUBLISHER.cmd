@echo off
cd /d "%~dp0"
py -3 -c "import tkinter" >nul 2>&1
if errorlevel 1 goto fallback
py -3 "%~dp0publisher.py"
goto done
:fallback
python "%~dp0publisher.py"
:done
if errorlevel 1 pause
