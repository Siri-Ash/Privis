@echo off
title Privis Local Collector — Desktop Control Panel
chcp 65001 >nul
cls

echo ======================================================================
echo   PRIVIS LOCAL HOST COLLECTOR — DESKTOP CONTROL PANEL
echo ======================================================================
echo.

cd /d "%~dp0"

:: Check Python
where python >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Python was not found in your system PATH.
    pause
    exit /b 1
)

echo Starting Privis Collector Desktop Application...
python -m collector.main
