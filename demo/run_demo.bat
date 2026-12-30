@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0.."
powershell -NoProfile -ExecutionPolicy Bypass -File "scripts\launch_gui.ps1" -Demo %*
exit /b %ERRORLEVEL%
