@echo off
setlocal
pushd "%~dp0" || exit /b 1
if not exist "nyarl-relay.exe" (
    echo Place nyarl-relay.exe beside this launcher.
    pause
    exit /b 1
)
"nyarl-relay.exe" --data-root "%~dp0data" --board 0.0.0.0:9000
if errorlevel 1 pause
popd
