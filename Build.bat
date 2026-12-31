@echo off
setlocal

set "SCRIPT_DIR=%~dp0"
set "DOWNLOADS=%USERPROFILE%\Downloads"
set "ISCC=D:\Inno Setup 7\ISCC.exe"
if not exist "%ISCC%" set "ISCC="

if not exist "%DOWNLOADS%" (
    echo Downloads folder was not found: %DOWNLOADS%
    goto :failed
)

if not defined ISCC if exist "%ProgramFiles%\Inno Setup 7\ISCC.exe" set "ISCC=%ProgramFiles%\Inno Setup 7\ISCC.exe"
if not defined ISCC if exist "%ProgramFiles%\Inno Setup 6\ISCC.exe" set "ISCC=%ProgramFiles%\Inno Setup 6\ISCC.exe"
if not defined ISCC if exist "%ProgramFiles(x86)%\Inno Setup 7\ISCC.exe" set "ISCC=%ProgramFiles(x86)%\Inno Setup 7\ISCC.exe"
if not defined ISCC if exist "%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe" set "ISCC=%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe"
if not defined ISCC for /f "delims=" %%I in ('where ISCC.exe 2^>nul') do if not defined ISCC set "ISCC=%%I"

if not defined ISCC (
    echo Inno Setup 6 or 7 was not found. Install Inno Setup and try again.
    goto :failed
)

echo Compiling the Windows application...
call "%SCRIPT_DIR%Compile.bat" --no-pause
if errorlevel 1 goto :failed

set "BUILD_DIR=%TEMP%\BlackHoleInstaller-%RANDOM%"
mkdir "%BUILD_DIR%"
if errorlevel 1 goto :failed

copy /Y "%SCRIPT_DIR%BlackHole.exe" "%BUILD_DIR%\BlackHole.exe" >nul
if errorlevel 1 goto :failed
copy /Y "%SCRIPT_DIR%LICENSE.txt" "%BUILD_DIR%\LICENSE.txt" >nul
if errorlevel 1 goto :failed
copy /Y "%SCRIPT_DIR%Extras\BlackHole.iss" "%BUILD_DIR%\BlackHole.iss" >nul
if errorlevel 1 goto :failed
copy /Y "%SCRIPT_DIR%Extras\Black Hole Installer.ico" "%BUILD_DIR%\Black Hole Installer.ico" >nul
if errorlevel 1 goto :failed
xcopy "%SCRIPT_DIR%Fonts" "%BUILD_DIR%\Fonts" /E /I /Y >nul
if errorlevel 1 goto :failed
xcopy "%SCRIPT_DIR%Icons" "%BUILD_DIR%\Icons" /E /I /Y >nul
if errorlevel 1 goto :failed

echo Creating the installer in %DOWNLOADS%...
"%ISCC%" --output-dir="%DOWNLOADS%" "%BUILD_DIR%\BlackHole.iss"
if errorlevel 1 goto :failed
if not exist "%DOWNLOADS%\Black_hole_setup.exe" goto :failed

if exist "%BUILD_DIR%" rmdir /s /q "%BUILD_DIR%"
echo Installer created: %DOWNLOADS%\Black_hole_setup.exe
pause
exit /b 0

:failed
if defined BUILD_DIR if exist "%BUILD_DIR%" rmdir /s /q "%BUILD_DIR%"
echo Build did not complete. Check the message above.
pause
exit /b 1
