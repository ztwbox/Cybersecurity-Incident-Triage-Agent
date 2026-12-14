@echo off
REM Start the Security Incident Diagnosis Chatbot (Windows)
setlocal
cd /d "%~dp0.."
set PYTHONUTF8=1

if not exist "venv\Scripts\python.exe" (
    echo [ERROR] venv not found. Create it first:
    echo     py -3.11 -m venv venv
    echo     venv\Scripts\python.exe -m pip install -r llm_analyzer\requirements.txt -r chatbot\requirements.txt
    pause
    exit /b 1
)

"venv\Scripts\python.exe" chatbot\server.py %*
pause
