@echo off
title Privis AIOps Observability Dashboard (HTTPS)
chcp 65001 >nul
cls

echo ======================================================================
echo   PRIVIS INTELLIGENT AIOPS OBSERVABILITY PLATFORM (HTTPS / TLS)
echo ======================================================================
echo.

:: Navigate to dashboard directory
cd /d "%~dp0"
if exist "dashboard\server.py" (
    cd dashboard
)

:: Check Python
where python >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Python was not found in your system PATH.
    echo Please install Python 3.12+ and make sure it is added to PATH.
    echo.
    pause
    exit /b 1
)

echo [1/3] Environment verified.
echo [2/3] Starting Local Collector Daemon over HTTPS...

:: Start real-time collector targeting HTTPS port 8443
start "" /B python collector.py --url https://localhost:8443 --id col-flipkart-blr-01 --key privis_key_flipkart_bengaluru_secret --interval 1 >nul 2>&1

echo [3/3] Opening dashboard in your default browser (HTTPS)...
start https://localhost:8443

echo.
echo ======================================================================
echo   DASHBOARD READY: https://localhost:8443
echo   (Press CTRL+C anytime in this window to stop the dashboard server)
echo ======================================================================
echo.

:: Start server in foreground with HTTPS
python run.py --port 8443
