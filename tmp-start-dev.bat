@echo off
cd /d "%~dp0"
set WEBVIEW2_USER_DATA_FOLDER=C:\Users\43591\AppData\Local\com.sealbox.app\EBWebView-dev4
if not exist "%WEBVIEW2_USER_DATA_FOLDER%" mkdir "%WEBVIEW2_USER_DATA_FOLDER%"
echo Starting Sealbox (dev) with Vite at http://127.0.0.1:1420 ...
start "" "%~dp0target\debug\sealbox.exe"
