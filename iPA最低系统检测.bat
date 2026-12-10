@echo off
chcp 65001 >nul
setlocal
set "PYTHONIOENCODING=utf-8"
set "PY=%~dp0runtime\python.exe"
if not exist "%PY%" (
  echo [错误] 找不到自带的运行环境 runtime\python.exe，请先运行 Install First.bat。
  pause
  exit /b 1
)
if "%~1"=="" (
  "%PY%" "%~dp0app\ipa_minos.py" --dialog
) else (
  "%PY%" "%~dp0app\ipa_minos.py" %*
)
echo.
pause
