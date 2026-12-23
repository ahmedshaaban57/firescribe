@echo off
rem FireScribe: double-click once to put an icon on the desktop. Double-click again if you move this folder.
rem It creates one shortcut file and nothing else. To remove it, delete the icon.
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0desktop\add-shortcut.ps1"
set "RC=%ERRORLEVEL%"
echo.
if not "%RC%"=="0" echo  The icon was not created. START_POLC.bat still works without it.
if /i not "%~1"=="/quiet" pause
exit /b %RC%
