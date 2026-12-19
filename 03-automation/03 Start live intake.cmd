@echo off
cd /d "%~dp0"
node.exe live\intake.mjs "%USERPROFILE%\Desktop\TRACE-SOC Example Drafts"
if errorlevel 1 pause
