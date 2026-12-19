@echo off
cd /d "%~dp0"
node.exe run-case.mjs %*
if errorlevel 1 pause
