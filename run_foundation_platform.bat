@echo off
setlocal
title SPIG Shared Foundation Platform - SOC Command Center
cd /d "%~dp0\spig_learning_platform"

echo ======================================================================
echo           SPIG - SECURE PIPELINE FOR IMAGE GUARDING
echo           SHARED FOUNDATION COURSE ^& THREAT MODEL PLATFORM
echo ======================================================================
echo.
echo [1/2] Checking database state...
if not exist "dev.db" (
    echo Database not initialized. Running seed...
    call npx tsx prisma/seed.ts
)

echo [2/2] Starting Next.js Production Platform on http://127.0.0.1:3000 ...
echo.
echo ======================================================================
echo   Open your browser at: http://localhost:3000
echo.
echo   TEAM SESSIONS:
echo     - Atanu:     Scanner Core (L1, L2, L6)
echo     - Riya:      Layers L3-L5 ^& Sandbox Decoder
echo     - Bikramjit: C Watcher ^& Quarantine CLI
echo     - Arijit:    Python Orchestrator ^& Docs
echo ======================================================================
echo.

npm run dev
pause
