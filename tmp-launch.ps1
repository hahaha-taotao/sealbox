$bat = Join-Path (Get-Location) "tmp-launch.bat"
& cmd.exe /c $bat
Start-Sleep -Seconds 3
Get-Process sealbox | Sort-Object StartTime -Descending | Select-Object -First 4 Id,MainWindowTitle,StartTime | Format-Table -AutoSize | Out-String
