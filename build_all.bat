@echo off
setlocal enabledelayedexpansion

echo ============================================================
echo  SPIG Build System — Secure Pre-Execution Image Guard
echo ============================================================
echo.

REM ── Prerequisites check ───────────────────────────────────────────────────

echo [1/5] Checking prerequisites...

where cmake >nul 2>&1
if %ERRORLEVEL% neq 0 (
    echo ERROR: cmake not found. Install CMake 3.20+ and add to PATH.
    exit /b 1
)

where cargo >nul 2>&1
if %ERRORLEVEL% neq 0 (
    echo ERROR: cargo not found. Install Rust from https://rustup.rs
    exit /b 1
)

where python >nul 2>&1
if %ERRORLEVEL% neq 0 (
    echo ERROR: python not found. Install Python 3.10+ and add to PATH.
    exit /b 1
)

python -c "import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)" >nul 2>&1
if %ERRORLEVEL% neq 0 (
    echo ERROR: Python 3.10+ required.
    python --version
    exit /b 1
)

echo    cmake:  OK
echo    cargo:  OK
echo    python: OK
echo.

REM ── Create bin directory ──────────────────────────────────────────────────

if not exist bin\ mkdir bin

REM ── Step 1: Build C watcher ───────────────────────────────────────────────

echo [2/5] Building C watcher (spig_watcher.exe + quarantine.exe)...
cd c_watcher

if exist build rmdir /s /q build
cmake -B build -G "Visual Studio 17 2022" -A x64 >build_cmake.log 2>&1
if %ERRORLEVEL% neq 0 (
    echo    VS 2022 not found, trying VS 2019...
    if exist build rmdir /s /q build
    cmake -B build -G "Visual Studio 16 2019" -A x64 >build_cmake.log 2>&1
    if %ERRORLEVEL% neq 0 (
        echo    Trying MinGW Makefiles...
        if exist build rmdir /s /q build
        cmake -B build -G "MinGW Makefiles" >build_cmake.log 2>&1
        if %ERRORLEVEL% neq 0 (
            echo ERROR: CMake configuration failed. See c_watcher\build_cmake.log
            cd ..
            exit /b 1
        )
    )
)

cmake --build build --config Release >build_output.log 2>&1
if %ERRORLEVEL% neq 0 (
    echo ERROR: C watcher build failed. See c_watcher\build_output.log
    type build_output.log
    cd ..
    exit /b 1
)

cd ..
echo    spig_watcher.exe: OK
echo    quarantine.exe:   OK
echo.

REM ── Step 2: Build Rust scanner ────────────────────────────────────────────

echo [3/5] Building Rust scanner (spig_scanner.exe + sandbox_decoder.exe)...
cd rust_scanner

cargo build --release >build_output.log 2>&1
if %ERRORLEVEL% neq 0 (
    echo ERROR: Rust scanner build failed. See rust_scanner\build_output.log
    type build_output.log
    cd ..
    exit /b 1
)

cd ..
echo    spig_scanner.exe:    OK
echo    sandbox_decoder.exe: OK
echo.

REM ── Step 3: Install Python dependencies ──────────────────────────────────

echo [4/5] Installing Python dependencies...
cd python_orchestrator

pip install -r requirements.txt --quiet
if %ERRORLEVEL% neq 0 (
    echo ERROR: pip install failed.
    cd ..
    exit /b 1
)

cd ..
echo    pydantic: OK
echo    rich:     OK
echo    psutil:   OK
echo.

REM ── Step 4: Verify all binaries ───────────────────────────────────────────

echo [5/5] Verifying build outputs...

set BUILD_OK=1

if not exist "bin\spig_watcher.exe" (
    echo    MISSING: bin\spig_watcher.exe
    set BUILD_OK=0
) else ( echo    FOUND:   bin\spig_watcher.exe )

if not exist "bin\quarantine.exe" (
    echo    MISSING: bin\quarantine.exe
    set BUILD_OK=0
) else ( echo    FOUND:   bin\quarantine.exe )

if not exist "rust_scanner\target\release\spig_scanner.exe" (
    echo    MISSING: rust_scanner\target\release\spig_scanner.exe
    set BUILD_OK=0
) else ( echo    FOUND:   rust_scanner\target\release\spig_scanner.exe )

if not exist "rust_scanner\target\release\sandbox_decoder.exe" (
    echo    MISSING: rust_scanner\target\release\sandbox_decoder.exe
    set BUILD_OK=0
) else ( echo    FOUND:   rust_scanner\target\release\sandbox_decoder.exe )

if not exist "python_orchestrator\main.py" (
    echo    MISSING: python_orchestrator\main.py
    set BUILD_OK=0
) else ( echo    FOUND:   python_orchestrator\main.py )

echo.

if %BUILD_OK% equ 0 (
    echo ============================================================
    echo  BUILD FAILED — one or more binaries are missing.
    echo ============================================================
    exit /b 1
)

echo ============================================================
echo  SPIG build complete. All binaries verified.
echo.
echo  To run SPIG:
echo    run_spig.bat [WATCH_DIR] [QUARANTINE_DIR]
echo.
echo  To generate test samples:
echo    python python_orchestrator\simulator.py
echo ============================================================

endlocal
exit /b 0
