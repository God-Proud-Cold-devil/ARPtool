@echo off
chcp 65001 >nul
echo ========================================
echo     ARPTool Build Script
echo ========================================

set "GXX=E:\panda\mingw64\bin\g++.exe"
set "SRC_DIR=src"
set "INC_DIR=include"
set "OUT_DIR=build"
set "EXE_NAME=arptool.exe"

if not exist %OUT_DIR% mkdir %OUT_DIR%

echo [INFO] Compiling with %GXX%...

"%GXX%" -std=c++17 -Wall -Wextra ^
    -I%INC_DIR% ^
    %SRC_DIR%\arp.cpp ^
    %SRC_DIR%\scanner.cpp ^
    %SRC_DIR%\spoof.cpp ^
    %SRC_DIR%\sniffer.cpp ^
    %SRC_DIR%\main.cpp ^
    -o %OUT_DIR%\%EXE_NAME% ^
    -lws2_32 -liphlpapi

if %ERRORLEVEL% EQU 0 (
    echo.
    echo [SUCCESS] Build completed!
    echo [OUTPUT] %OUT_DIR%\%EXE_NAME%
) else (
    echo.
    echo [ERROR] Build failed!
)

echo.
pause