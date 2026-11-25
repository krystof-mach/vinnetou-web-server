@echo off
setlocal
cd /d "%~dp0"
echo Validating vinnetou.toml...
"%~dp0vinnetou.exe" check -c "%~dp0vinnetou.toml"
if errorlevel 1 (
    echo Configuration check failed. Fix vinnetou.toml and retry.
    pause
    exit /b 1
)
echo Starting Vinnetou...
echo   HTTP:          http://localhost:8080
echo   HTTPS:         https://localhost:8443
echo   Control Plane: http://127.0.0.1:9090
"%~dp0vinnetou.exe" start -c "%~dp0vinnetou.toml"
