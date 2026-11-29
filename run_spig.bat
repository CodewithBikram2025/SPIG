@echo off
setlocal enabledelayedexpansion

REM ── Argument handling ─────────────────────────────────────────────────────
REM Usage: run_spig.bat [WATCH_DIR] [QUARANTINE_DIR]


if "%~1"=="" (
    set WATCH_DIR=%CD%\watch
) else (
    set WATCH_DIR=%~1
)

if "%~2"=="" (
    set QUARANTINE_DIR=C:\ProgramData\SPIG\quarantine
) else (
    set QUARANTINE_DIR=%~2
)

REM ── Binary paths ──────────────────────────────────────────────────────────

set SCANNER_BIN=%CD%\rust_scanner\target\release\spig_scanner.exe
set WATCHER_BIN=%CD%\bin\spig_watcher.exe
set QUARANTINE_BIN=%CD%\bin\quarantine.exe
set PYTHON_DIR=%CD%\python_orchestrator

REM ── Pre-flight checks ─────────────────────────────────────────────────────

if not exist "%SCANNER_BIN%" (
    echo ERROR: %SCANNER_BIN% not found. Run build_all.bat first.
    exit /b 1
)
if not exist "%WATCHER_BIN%" (
    echo ERROR: %WATCHER_BIN% not found. Run build_all.bat first.
    exit /b 1
)
if not exist "%QUARANTINE_BIN%" (
    echo ERROR: %QUARANTINE_BIN% not found. Run build_all.bat first.
    exit /b 1
)
if not exist "%PYTHON_DIR%\main.py" (
    echo ERROR: %PYTHON_DIR%\main.py not found.
    exit /b 1
)

if /I not "%WATCH_DIR:~0,2%"=="C:" (
    echo ERROR: WATCH_DIR must be on drive C: because the quarantine folder is on C:.
    echo        Move the project to C:\SPIG or pass a watch folder on C:.
    exit /b 1
)

REM ── Create directories ─────────────────────────────────────────────────────

if not exist "%WATCH_DIR%"      mkdir "%WATCH_DIR%"
if not exist "%QUARANTINE_DIR%" mkdir "%QUARANTINE_DIR%"
if not exist "C:\ProgramData\SPIG\logs\"     mkdir "C:\ProgramData\SPIG\logs"
if not exist "C:\ProgramData\SPIG\metadata\" mkdir "C:\ProgramData\SPIG\metadata"
if not exist "C:\ProgramData\SPIG\release\"  mkdir "C:\ProgramData\SPIG\release"

REM ── Apply registry lockdown ────────────────────────────────────────────────
REM Disables Windows thumbnail generation and preview handlers BEFORE
REM the C watcher starts — closing the race condition window.

if "%SPIG_LOCKDOWN%"=="1" (
    echo Applying registry lockdown...
    python "%PYTHON_DIR%\registry_lockdown.py" apply
    if %ERRORLEVEL% neq 0 echo WARNING: Registry lockdown partially failed. Continuing anyway.
) else (
    echo Registry lockdown skipped. Set SPIG_LOCKDOWN=1 to enable it.
)

echo.
echo ============================================================
echo  SPIG — Secure Pre-Execution Image Guard
echo  Watch directory:      %WATCH_DIR%
echo  Quarantine directory: %QUARANTINE_DIR%
echo  Press Ctrl+C to stop.
echo ============================================================
echo.

REM ── Launch orchestrator ────────────────────────────────────────────────────
REM The orchestrator spawns the C watcher and per-file Rust scanners internally.
REM Do NOT launch spig_watcher.exe directly — orchestrator manages its lifecycle.

python "%PYTHON_DIR%\main.py" ^
    --watch-dir "%WATCH_DIR%" ^
    --quarantine-dir "%QUARANTINE_DIR%" ^
    --scanner-bin "%SCANNER_BIN%" ^
    --watcher-bin "%WATCHER_BIN%" ^
    --quarantine-bin "%QUARANTINE_BIN%"

REM ── Restore registry on exit ───────────────────────────────────────────────

echo.
if "%SPIG_LOCKDOWN%"=="1" (
    echo Restoring registry defaults...
    python "%PYTHON_DIR%\registry_lockdown.py" restore
    if %ERRORLEVEL% neq 0 echo WARNING: Registry restore failed. Run: python "%PYTHON_DIR%\registry_lockdown.py" restore
)

echo SPIG stopped.
endlocal
exit /b 0