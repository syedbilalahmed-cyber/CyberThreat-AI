# CyberThreat AI PowerShell Launcher
Write-Host "===================================================" -ForegroundColor Cyan
Write-Host "      Launching CyberThreat AI Platform" -ForegroundColor Cyan
Write-Host "===================================================" -ForegroundColor Cyan
Write-Host ""

$rootDir = $PSScriptRoot

Write-Host "Starting Unified Application Server (Frontend + Backend + AI ML Model)..." -ForegroundColor Yellow
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$rootDir\backend'; python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload"

Write-Host "Waiting 3 seconds for server to initialize..." -ForegroundColor Yellow
Start-Sleep -Seconds 3

Write-Host "Opening CyberThreat AI in your browser..." -ForegroundColor Green
Start-Process "http://localhost:8000"

Write-Host "===================================================" -ForegroundColor Cyan
Write-Host "  System is UP and RUNNING!" -ForegroundColor Green
Write-Host "  Single Unified Link: http://localhost:8000" -ForegroundColor White
Write-Host "  API Documentation:   http://localhost:8000/docs" -ForegroundColor White
Write-Host "===================================================" -ForegroundColor Cyan

