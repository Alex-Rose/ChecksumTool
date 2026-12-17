@echo off
rem Builds target\release\ChecksumToolSetup.exe, with the app embedded in it.
cd /d "%~dp0"
cargo build --release -p checksum_tool || exit /b 1
cargo build --release -p checksum_tool_setup || exit /b 1
echo.
echo Built target\release\ChecksumToolSetup.exe
