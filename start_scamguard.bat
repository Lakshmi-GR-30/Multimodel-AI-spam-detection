@echo off
setlocal
set "ROOT=%~dp0"

echo Starting ScamGuard AI Backend (port 8001)...
start "ScamGuard AI Backend" powershell -NoExit -Command "Set-Location '%ROOT%backend'; $env:CORS_ORIGINS='http://localhost:5174,http://127.0.0.1:5174'; .\.venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8001"

echo Starting ScamGuard AI Frontend (port 5174)...
start "ScamGuard AI Frontend" powershell -NoExit -Command "Set-Location '%ROOT%frontend'; $env:VITE_BACKEND_URL='http://127.0.0.1:8001'; npm run dev -- --host 127.0.0.1 --port 5174"

timeout /t 3 /nobreak >nul
start "" "http://127.0.0.1:5174/"
