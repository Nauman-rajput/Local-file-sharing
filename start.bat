@echo off
title LocalDrop [Rust Turbo] - Local IP File Sharing
cd /d "%~dp0"
if not exist "localdrop.exe" (
    echo Building LocalDrop Rust binary first...
    cargo build --release
    if %errorlevel% neq 0 (
        echo Build failed! Make sure Rust / Cargo is installed.
        pause
        exit /b 1
    )
    for /r target %%F in (localdrop.exe) do copy /y "%%F" "localdrop.exe" >nul
)
echo Starting LocalDrop Rust Turbo Server...
echo Open the printed Laptop URL (with ?admin= token) from the console below.
echo.
"localdrop.exe"
pause
