@echo off
rem FireScribe (polc): double-click to open the policy studio in your browser (Windows).
rem It only compiles, checks and explains policies on this computer. Applying rules to a firewall needs Linux.
setlocal
cd /d "%~dp0"
title FireScribe

rem 1. Find Python 3.10 or newer (the "py" launcher first, then python on PATH).
set "PY="
where py >nul 2>nul && py -3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>nul && set "PY=py -3"
if not defined PY (
  where python >nul 2>nul && python -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>nul && set "PY=python"
)
if not defined PY (
  echo.
  echo  FireScribe needs Python 3.10 or newer, and it was not found on this computer.
  echo.
  echo  1. Open https://www.python.org/downloads/ and install the latest Python 3.
  echo  2. In the installer, tick "Add python.exe to PATH".
  echo  3. Double-click START_POLC.bat again.
  echo.
  echo  Nothing else needs to be installed: it uses only Python's standard library.
  echo.
  pause
  exit /b 1
)

rem 2. First run: a quick self-check (no downloads, nothing installed, nothing changed).
if not exist ".polc-ready" (
  echo First run: checking that FireScribe works on this computer...
  %PY% -m polc check examples\pos_payments.pol >nul 2>nul
  if errorlevel 1 (
    echo  FireScribe could not compile its own example. Run this in a terminal to see why:
    echo    %PY% -m polc check examples\pos_payments.pol
    pause
    exit /b 1
  )
  echo ok> ".polc-ready"
)

rem 3. Start the local page and open it in the browser. Close this window to stop it.
echo.
echo  FireScribe is starting. Your browser opens by itself; the address is printed below.
echo  Close this window to stop it.
echo  Note: this page compiles and explains policies. Loading the rules into a firewall
echo        (polc apply) needs a Linux machine, for example WSL2 or the gateway itself.
echo.
%PY% -m polc gui
if errorlevel 1 pause
endlocal
