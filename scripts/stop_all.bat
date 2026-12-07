@echo off
title SentinelTwin - Stop Services
echo ======================================================================
echo   [-] Stopping SentinelTwin Services on Ports 5000 and 5173...
echo ======================================================================

for /f "tokens=5" %%a in ('netstat -aon ^| findstr /R ":5000 .*LISTENING"') do (
    if not "%%a"=="0" taskkill /f /pid %%a 2>nul
)

for /f "tokens=5" %%a in ('netstat -aon ^| findstr /R ":5173 .*LISTENING"') do (
    if not "%%a"=="0" taskkill /f /pid %%a 2>nul
)

echo [+] All services stopped.
pause
