@echo off
rem Windows equivalent of run.sh: launch the workbench with the project venv.
setlocal
set "ROOT=%~dp0"
set "VENV_PYTHON=%ROOT%.venv\Scripts\python.exe"

if not exist "%VENV_PYTHON%" (
    echo Error: virtualenv not found at %ROOT%.venv
    echo Create it first:
    echo   python -m venv .venv
    echo   .venv\Scripts\pip install -r requirements.txt
    exit /b 1
)

rem Run from the project root so app.main resolves, even when double-clicked.
pushd "%ROOT%"
"%VENV_PYTHON%" -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload %*
popd
