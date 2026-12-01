@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
echo INCLUDE=%INCLUDE% > "%TEMP%\sealbox-cl.log"
"C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Tools\MSVC\14.50.35717\bin\HostX64\x64\cl.exe" -nologo -MD -Z7 -Brepro -I "C:\Users\43591\.cargo\registry\src\rsproxy.cn-e3de039b2554c837\ring-0.17.14\include" -I "C:\Users\43591\.cargo\registry\src\rsproxy.cn-e3de039b2554c837\ring-0.17.14\pregenerated" -W4 /Gy /Zc:wchar_t /Zc:forScope /Zc:inline /Wall /wd4127 /wd4464 /wd4514 /wd4710 /wd4711 /wd4820 /wd5045 -DNDEBUG -Fo"%TEMP%\curve25519.obj" -c "C:\Users\43591\.cargo\registry\src\rsproxy.cn-e3de039b2554c837\ring-0.17.14\crypto\curve25519\curve25519.c" >> "%TEMP%\sealbox-cl.log" 2>&1
echo EXIT=%ERRORLEVEL% >> "%TEMP%\sealbox-cl.log"
echo LOG=%TEMP%\sealbox-cl.log
