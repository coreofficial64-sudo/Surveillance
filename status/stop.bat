@echo off
REM Stops the background watcher (asks for the password if one is set).

python.exe "%~dp0main.py" stop
pause
