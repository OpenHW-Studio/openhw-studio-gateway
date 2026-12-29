@echo off
echo ===================================================
echo    OpenHW Studio - Unified IoT Gateway (Go)
echo    ESP32 + STM32F4 + Pico/RP2350 - Port 5030
echo ===================================================
echo.

cd /d "%~dp0"

:: Add downloaded Go to PATH if present in D:\fossee\go\bin
if exist "D:\fossee\go\bin\go.exe" (
    set "PATH=D:\fossee\go\bin;%PATH%"
)

set "GOCACHE=D:\fossee\data\gocache"
set "GOPATH=D:\fossee\data\gopath"

IF EXIST "openhw-gw.exe" (
    echo [INFO] Found pre-compiled gateway binary: openhw-gw.exe
    goto :run_gateway
)

echo [INFO] Compiling Gateway using Go...
go build -o openhw-gw.exe .
IF %ERRORLEVEL% EQU 0 (
    echo [SUCCESS] Build succeeded!
    goto :run_gateway
)

echo [ERROR] Build failed. Please check your internet connection for Go module downloads.
pause
exit /b 1

:run_gateway
echo.
echo [SUCCESS] Starting Unified Gateway on 127.0.0.1:5030 ...
echo Point boards to ws://127.0.0.1:5030/api/network-gateway
echo.
echo Press Ctrl+C to stop.
echo.
openhw-gw.exe
