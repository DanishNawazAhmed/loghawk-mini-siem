@echo off
rem LogHawk SIEM launcher for Windows. Double-click or run: start.bat
setlocal
cd /d "%~dp0"

rem Find Python: the py launcher, then the per-user install, then python on PATH.
set "PY="
where py >nul 2>nul && py -3 --version >nul 2>nul && set "PY=py -3"
if not defined PY if exist "%LOCALAPPDATA%\Programs\Python\Python312\python.exe" set "PY="%LOCALAPPDATA%\Programs\Python\Python312\python.exe""
if not defined PY (python --version >nul 2>nul && set "PY=python")
if not defined PY (echo Python 3.11+ was not found. Install it from python.org and rerun. & goto :fail)

rem Use the per-user Node.js install when it is not on PATH in this window.
if exist "%LOCALAPPDATA%\Programs\nodejs\npm.cmd" set "PATH=%LOCALAPPDATA%\Programs\nodejs;%PATH%"

rem 1. Backend packages
%PY% -c "import fastapi, uvicorn, yaml, httpx" >nul 2>nul || (
  echo Installing backend packages...
  %PY% -m pip install -r backend\requirements.txt || goto :fail
)

rem 2. Dashboard build (only when the frontend exists and has not been built yet)
if exist frontend\package.json if not exist frontend\dist (
  where npm >nul 2>nul || (echo Node.js is needed to build the dashboard. Install Node LTS and rerun. & goto :fail)
  echo Building the dashboard, this takes a minute the first time...
  pushd frontend
  if not exist node_modules call npm install || (popd & goto :fail)
  call npm run build || (popd & goto :fail)
  popd
)

rem 3. Run the server (serves the API and the dashboard on one port)
echo.
echo LogHawk is starting. Open http://localhost:8000 in your browser.
echo Press Ctrl+C in this window to stop.
echo.
cd backend
%PY% -m uvicorn main:app --host 127.0.0.1 --port 8000
goto :eof

:fail
echo.
echo Setup failed. Read the message above, fix it, and run start.bat again.
pause
exit /b 1
