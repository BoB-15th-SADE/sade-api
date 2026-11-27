@echo off
rem SADE on Windows: runs sade.ps1 with the same commands, even where PowerShell scripts are blocked.
rem   sade.cmd load    (in an unpacked offline bundle)    sade.cmd status    sade.cmd down
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0sade.ps1" %*
exit /b %ERRORLEVEL%
