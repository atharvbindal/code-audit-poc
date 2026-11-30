@echo off
rem Install Ghidra and JADX for REA into this project's .rea-engines folder.
rem Double-click this file. It shows what it will download, asks once, then installs.
setlocal
cd /d "%~dp0"
title Install REA engines (Ghidra + JADX)
set "PY=%~dp0.venv\Scripts\python.exe"
set "SCRIPT=%~dp0setup_rea_engines.ps1"

if not exist "%~dp0.rea-runtime\node_modules\rea-agents\scripts\rea.mjs" (
    echo REA itself is not installed yet. Installing it first with setup_rea.ps1...
    powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0setup_rea.ps1"
    if errorlevel 1 goto :fail
)

echo Checking what will be downloaded...
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%" -DryRun -Jadx
if errorlevel 1 goto :fail
echo.
echo This downloads about 590 MB into .rea-engines\ in this folder, plus about 200 MB
echo for a portable JDK 21 if this PC has none. Nothing is installed system-wide,
echo no admin rights are needed, and every file is checked against its SHA-256.
choice /C YN /N /M "Install Ghidra and JADX now? [Y/N] "
if errorlevel 2 (
    echo Cancelled. Nothing was downloaded.
    goto :end
)

echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%" -Jadx
if errorlevel 1 goto :fail

echo.
echo Readiness:
if exist "%PY%" (
    "%PY%" -B -c "import rea_engines; [print('  %%-8s %%-11s %%s' %% (r['title'], r['state'], r['detail'])) for r in rea_engines.local_status() if r['id'] in ('ghidra','jadx')]"
)
echo.
echo Done. In the web UI, open Available tools - REA and click "Check with REA".
goto :end

:fail
echo.
echo The installation stopped with an error (see the messages above). Nothing outside .rea-engines was changed.
:end
echo.
pause
