@echo off
title LocalDrop Rust - Setup and Requirements Installer
cd /d "%~dp0"

set "NO_PAUSE=0"
echo %* | findstr /i "\-CheckOnly \-NoLaunch" >nul 2>&1
if %errorlevel% equ 0 set "NO_PAUSE=1"

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0setup.ps1" %*
set "EXITCODE=%errorlevel%"

if "%NO_PAUSE%"=="0" (
    echo.
    pause
)
exit /b %EXITCODE%
