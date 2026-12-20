@echo off
rem OCTIGARD V1 -- installer (Windows, Command Prompt)
rem By Jonathan M.M. Kayomba, AVERIIC SYSTEMS.
rem
rem Creates a virtual environment, installs the OCTIGARD package into
rem it, provisions the installation (fresh per-install guard keys and a
rem dashboard access token, generated from OS randomness and stored in
rem the install file), and prints the launch command. The access token
rem is printed once, by the provisioning step below -- store it.
rem
rem   install.bat                 install into .\.venv
rem   set OCTIGARD_VENV=C:\path   before running to change the venv path
rem   set OCTIGARD_HOME=C:\path   where the install file lives
setlocal
cd /d "%~dp0"

if defined OCTIGARD_VENV (set "VENV=%OCTIGARD_VENV%") else (set "VENV=.venv")

echo OCTIGARD V1 installer
echo   virtual environment: %VENV%

where py >nul 2>nul
if %ERRORLEVEL%==0 (
  py -3 -m venv "%VENV%"
) else (
  python -m venv "%VENV%"
)
if %ERRORLEVEL% neq 0 goto :fail

"%VENV%\Scripts\pip.exe" install .
if %ERRORLEVEL% neq 0 goto :fail

echo.
echo Provisioning this installation (keys + dashboard access token):
"%VENV%\Scripts\octigard.exe" --provision
if %ERRORLEVEL% neq 0 goto :fail

echo.
echo Install complete.
echo   Launch the dashboard:  %VENV%\Scripts\octigard.exe
echo   Run the test suite:    %VENV%\Scripts\python.exe test_octigard.py   (from this directory)
endlocal
exit /b 0

:fail
echo.
echo Install failed. Check that Python 3.10 or newer is installed and on PATH.
endlocal
exit /b 1
