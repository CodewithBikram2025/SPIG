@echo off
setlocal
title SPIG Security Gateway - Web Application Server
cd /d "%~dp0"

echo ======================================================================
echo           SPIG - SECURE PIPELINE FOR IMAGE GUARDING
echo                ENTERPRISE WEB APPLICATION SERVER
echo ======================================================================
echo.
echo [1/3] Checking Python runtime...
python --version >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python not found in PATH! Please ensure Python 3.10+ is installed.
    pause
    exit /b 1
)

echo [2/3] Checking compiled Rust scanner binary...
if not exist "rust_scanner\target\release\spig_scanner.exe" (
    echo [WARNING] spig_scanner.exe not found in rust_scanner\target\release!
    echo Running build_all.bat or building scanner...
)

echo [3/3] Starting SPIG FastAPI Web Server on http://127.0.0.1:8000 ...
echo.
echo ======================================================================
echo   Open your browser at: http://localhost:8000
echo.
echo   DEMO CREDENTIALS:
echo     SecOps Administrator: admin@spig.io  /  Admin@123
echo     Enterprise User:      user@spig.io   /  User@123
echo ======================================================================
echo.

python -m uvicorn web.app:app --host 0.0.0.0 --port 8000 --reload
pause
