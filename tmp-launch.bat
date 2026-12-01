@echo off
for /d %%D in (E:\project\*) do (
  if exist "%%D\target\release\sealbox.exe" (
    start "sealbox-release" "%%D\target\release\sealbox.exe"
    echo started
    goto :eof
  )
)
echo not-found
