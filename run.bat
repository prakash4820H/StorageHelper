@echo off
REM StorageHelper launcher — double-click to open the GUI
cd /d "%~dp0"
python -m storage_helper.gui
if errorlevel 1 (
  echo.
  echo Failed to start. Make sure Python 3 is installed and on PATH.
  pause
)
