@echo off
rem Start the Code Audit Agent web UI. Double-click this file, or run it from a terminal.
rem Extra arguments are passed to web_app.py, for example:  start_ui.cmd --port 8800
rem Set NO_BROWSER=1 to start the server without opening a browser tab.
rem On every start it checks .venv and repairs it (for example after copying this folder to another PC).
setlocal
cd /d "%~dp0"
title Code Audit Agent
set "PY=%~dp0.venv\Scripts\python.exe"
set "IMPORTS=import starlette, uvicorn, sse_starlette, multipart, yaml, openai, langchain, langchain_openai, langgraph, mcp"
if defined START_UI_IMPORTS set "IMPORTS=%START_UI_IMPORTS%"

rem ---------------------------------------------------------------- venv health
if not exist "%PY%" goto :create
"%PY%" -c "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>nul
if errorlevel 1 (
    echo The .venv folder does not work on this PC (copied from another computer, or Python older than 3.11^).
    echo Rebuilding it...
    rmdir /s /q "%~dp0.venv"
    goto :create
)
"%PY%" -c "%IMPORTS%" >nul 2>nul
if errorlevel 1 goto :install
goto :ready

:create
call :find_python
if not defined BASEPY (
    echo.
    echo Python 3.11, 3.12 or 3.13 ^(64-bit^) is required and was not found.
    echo Install it from https://www.python.org/downloads/  ^(tick "Add python.exe to PATH"^)
    echo or run:  winget install --id Python.Python.3.13 --exact
    echo Then double-click start_ui.cmd again.
    goto :fail
)
echo Creating the Python environment with %BASEPY%...
%BASEPY% -m venv "%~dp0.venv"
if not exist "%PY%" (
    echo Could not create .venv. Check the messages above.
    goto :fail
)

:install
echo Installing packages (first run: a few minutes, about 450 MB on disk)...
"%PY%" -m pip install --disable-pip-version-check -q --upgrade pip
"%PY%" -m pip install --disable-pip-version-check -r requirements.txt -c requirements.lock
if errorlevel 1 (
    echo.
    echo Installing packages failed. Check your internet connection and the messages above.
    goto :fail
)
"%PY%" -c "%IMPORTS%" >nul 2>nul
if errorlevel 1 (
    echo.
    echo Packages installed, but the app still cannot load them. Delete the .venv folder and try again.
    goto :fail
)

:ready
if not exist "openai_config.txt" (
    echo.
    echo No model is configured yet. The page will open the Settings dialog so you can
    echo enter any OpenAI-compatible API: base URL, model, and API key.
    echo.
)

set "OPEN=--open"
if defined NO_BROWSER set "OPEN="

echo.
echo  Code Audit Agent is starting. The address is printed below.
echo  Keep this window open while you use it. Press Ctrl+C or close the window to stop.
echo.
"%PY%" web_app.py %OPEN% %*
if errorlevel 1 (
    echo.
    echo The server stopped with an error. If the port is in use, try:  start_ui.cmd --port 8800
    goto :fail
)
exit /b 0

rem ----------------------------------------------------- pick a suitable Python
:find_python
set "BASEPY="
where py >nul 2>nul
if not errorlevel 1 (
    for %%V in (3.13 3.12 3.11) do (
        if not defined BASEPY (
            py -%%V-64 -c "import sys" >nul 2>nul && set "BASEPY=py -%%V-64"
        )
    )
)
if defined BASEPY exit /b 0
rem "python" may be the Microsoft Store placeholder; the check below rejects it.
python -c "import sys, struct; sys.exit(0 if sys.version_info >= (3, 11) and struct.calcsize('P') == 8 else 1)" >nul 2>nul
if not errorlevel 1 set "BASEPY=python"
exit /b 0

:fail
echo.
pause
exit /b 1
