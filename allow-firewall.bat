@echo off
:: Adds hardened Windows Firewall inbound rules restricted strictly to LocalSubnet (LAN only, never WAN/internet)
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator permission to add hardened LAN-only Windows Firewall rule...
    powershell -Command "Start-Process '%~f0' -Verb RunAs"
    exit /b
)

echo Adding LAN-only (LocalSubnet) Windows Firewall rules for LocalDrop Rust (Port 8080)...
netsh advfirewall firewall delete rule name="LocalDrop Rust LAN (8080)" >nul 2>&1
netsh advfirewall firewall add rule name="LocalDrop Rust LAN (8080)" dir=in action=allow protocol=TCP localport=8080 remoteip=LocalSubnet profile=private,domain,public

if exist "%~dp0localdrop.exe" (
    netsh advfirewall firewall delete rule name="LocalDrop Rust App" >nul 2>&1
    netsh advfirewall firewall add rule name="LocalDrop Rust App" dir=in action=allow program="%~dp0localdrop.exe" remoteip=LocalSubnet profile=private,domain,public
)

if %errorlevel% equ 0 (
    echo.
    echo SUCCESS! Port 8080 & LocalDrop Rust are now allowed ONLY for devices on your local LAN subnet.
) else (
    echo.
    echo Failed to add firewall rule. Please check Windows Defender Firewall settings manually.
)
echo.
pause
