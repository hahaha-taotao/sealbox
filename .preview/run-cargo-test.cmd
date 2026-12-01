@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
cd /d E:\project\密码管理器
set CARGO_TARGET_DIR=C:\Users\43591\AppData\Local\Temp\sealbox-target
cargo test --manifest-path src-tauri\Cargo.toml
exit /b %ERRORLEVEL%
