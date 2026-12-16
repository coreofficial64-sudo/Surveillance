@echo off
REM Use THIS file (not run.bat) for Windows Startup / unattended launch.
REM
REM The password check is NOT skipped - it still runs inside main.py and
REM still has to match ACCESS_PASSWORD exactly. The only difference is that
REM this script supplies the password itself (via an environment variable)
REM instead of popping up a dialog, since nobody is there to type it at
REM boot. That means the real password is sitting here in plain text, so
REM treat this .bat file itself as sensitive - anyone who can open or copy
REM it can read the password straight out of it.
REM
REM Keep the value below in sync with ACCESS_PASSWORD in main.py.

set MAIN_PY_AUTO_PASSWORD=
start "" "pythonw.exe" "%~dp0main.py"
