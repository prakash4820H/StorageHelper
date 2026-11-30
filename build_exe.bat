@echo off
REM Build single-file StorageHelper.exe (double-click or run from cmd)
cd /d "%~dp0"
python -m PyInstaller --onefile --windowed --name StorageHelper --icon storage_helper\icon.ico storage_helper\launcher.py
echo.
echo Done: dist\StorageHelper.exe
