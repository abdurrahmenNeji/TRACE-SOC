@echo off
cd /d "%~dp0"
node.exe start.mjs
if errorlevel 1 pause
