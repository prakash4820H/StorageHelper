@echo off
REM Build single-file StorageHelper.exe from the committed spec.
REM The spec is console mode on purpose: the CLI must keep working.
cd /d "%~dp0"
python -m PyInstaller --noconfirm --clean StorageHelper.spec
echo.
echo Done: dist\StorageHelper.exe
