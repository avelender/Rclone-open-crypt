@echo off
setlocal
set "ROOT=%~dp0"
set "GO=%ROOT%.tools\go\bin\go.exe"
if not exist "%GO%" set "GO=go"
cd /d "%ROOT%"

"%GO%" test ./...
if errorlevel 1 exit /b 1

"%GO%" build -trimpath -ldflags "-s -w -H=windowsgui" -o dist\RcloneOpenCrypt.exe .\cmd\rclone-open-crypt
if errorlevel 1 exit /b 1

echo Built dist\RcloneOpenCrypt.exe
