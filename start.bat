@echo off
title CyberThreat AI Launcher
echo ===================================================
echo       Launching CyberThreat AI Platform
echo ===================================================
echo.

cd /d "%~dp0"

echo Starting Unified Application Server (Frontend + Backend + AI ML Model)...
start "CyberThreat AI Server" cmd /k "cd /d "%~dp0backend" && python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload"

echo Waiting 3 seconds for server to initialize...
timeout /t 3 /nobreak > nul

echo.
echo Opening CyberThreat AI in your browser...
start http://localhost:8000

echo ===================================================
echo   System is UP and RUNNING!
echo   Single Unified Link: http://localhost:8000
echo   API Documentation:   http://localhost:8000/docs
echo ===================================================
echo.
echo Press any key to close this launcher window (server stays running).
pause > nul

