@echo off
setlocal

set "SCRIPT_DIR=%~dp0"
set "REQUIREMENTS_FILE=%SCRIPT_DIR%Requirements.txt"
set "APP_ICON=%SCRIPT_DIR%Icons\BlackHole_Icon.ico"
set "OUTPUT_EXE=%SCRIPT_DIR%BlackHole.exe"
set "LOG_DIR=%SCRIPT_DIR%Log"

if not exist "%REQUIREMENTS_FILE%" (
    echo Requirements.txt was not found beside Compile.bat.
    goto :failed
)
if not exist "%APP_ICON%" (
    echo The Black Hole application icon was not found.
    goto :failed
)

where py >nul 2>&1
if errorlevel 1 (
    echo Python Launcher for Windows was not found. Install Python and try again.
    goto :failed
)

echo Installing application requirements...
py -m pip install -r "%REQUIREMENTS_FILE%"
if errorlevel 1 goto :failed

py -m pip install pyinstaller
if errorlevel 1 goto :failed

if not exist "%LOG_DIR%" mkdir "%LOG_DIR%"
if exist "%LOG_DIR%\build" rmdir /s /q "%LOG_DIR%\build"
if exist "%LOG_DIR%\BlackHole.spec" del /q "%LOG_DIR%\BlackHole.spec"

echo Building BlackHole.exe...
py -m PyInstaller --noconfirm --onefile --windowed --clean ^
    --icon "%APP_ICON%" ^
    --add-data "%SCRIPT_DIR%Icons;Icons" ^
    --add-data "%SCRIPT_DIR%Fonts;Fonts" ^
    --add-data "%SCRIPT_DIR%webui;webui" ^
    --add-data "%SCRIPT_DIR%LICENSE.txt;." ^
    --collect-all webview ^
    --collect-all pythonnet ^
    --collect-all clr_loader ^
    --collect-all PIL ^
    --hidden-import=customtkinter ^
    --hidden-import=tkinter ^
    --hidden-import=PIL ^
    --hidden-import=PIL.ImageTk ^
    --hidden-import=cryptography ^
    --hidden-import=cryptography.hazmat.backends ^
    --hidden-import=cryptography.hazmat.primitives.kdf.pbkdf2 ^
    --hidden-import=docx ^
    --hidden-import=odf ^
    --hidden-import=odf.opendocument ^
    --hidden-import=odf.text ^
    --hidden-import=urllib.request ^
    --hidden-import=pptx ^
    --hidden-import=darkdetect ^
    --hidden-import=webview.platforms.edgechromium ^
    --hidden-import=webview.platforms.winforms ^
    --hidden-import=clr ^
    --hidden-import=clr_loader ^
    --hidden-import=win32event ^
    --hidden-import=win32api ^
    --hidden-import=winerror ^
    --distpath "%SCRIPT_DIR:~0,-1%" ^
    --workpath "%LOG_DIR%\build\BlackHole" ^
    --specpath "%LOG_DIR%" ^
    "%SCRIPT_DIR%BlackHole.py"
if errorlevel 1 goto :failed

if not exist "%OUTPUT_EXE%" (
    echo PyInstaller finished without creating BlackHole.exe.
    goto :failed
)

echo Built %OUTPUT_EXE%
if /I not "%~1"=="--no-pause" pause
exit /b 0

:failed
echo Build failed.
if /I not "%~1"=="--no-pause" pause
exit /b 1
