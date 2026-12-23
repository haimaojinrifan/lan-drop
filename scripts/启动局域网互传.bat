@echo off
chcp 65001 >nul
setlocal EnableDelayedExpansion

set "BASE_DIR=%~dp0"
set "EXE=%BASE_DIR%landrop.exe"
if not exist "%EXE%" (
    set "EXE=%BASE_DIR%..\build\landrop.exe"
)

if not exist "%EXE%" (
    echo [错误] 未找到 landrop.exe，请确保脚本与 landrop.exe 位于同一目录。
    pause
    exit /b 1
)

set "SHARE_ARGS="
:parse_args
if "%~1"=="" goto run_server
set "SHARE_ARGS=!SHARE_ARGS! --share "%~1""
shift
goto parse_args

:run_server
cd /d "%BASE_DIR%"
if defined SHARE_ARGS (
    "%EXE%" serve !SHARE_ARGS!
) else (
    "%EXE%" serve
)

if errorlevel 1 (
    echo.
    echo 程序异常退出，按任意键关闭窗口...
    pause >nul
)
