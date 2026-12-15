@echo off
rem Windows launcher for computer_scan.py.
rem Close Edge, Firefox and Chrome first, then right-click this file and
rem choose "Run as administrator" to see everything (firewall details,
rem antivirus exclusions, remote logins, other users' browsers).
rem Extra options are passed through, for example:
rem   scan_computer.bat --app-privacy-report "%USERPROFILE%\Downloads\App_Privacy_Report.ndjson"

cd /d "%~dp0"
where py >nul 2>nul
if %errorlevel%==0 (
  py -3 computer_scan.py %*
  goto end
)
where python >nul 2>nul
if %errorlevel%==0 (
  python computer_scan.py %*
  goto end
)
echo Python 3 is not installed. Install it by running this in a terminal:
echo     winget install -e --id Python.Python.3.12
echo then run this file again.
:end
pause
