@echo off
setlocal
cd /d "%~dp0"
"%~dp0vinnetou.exe" stop -c "%~dp0vinnetou.toml"
pause
