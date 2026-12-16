@echo off
REM Opens the interactive log browser.
REM Commands inside: cd <folder> | cd .. | tree [depth] | log [subfolder] | all (or 전체) | help | exit

python.exe "%~dp0main.py" log
