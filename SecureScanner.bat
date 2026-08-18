@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"

set PYTHON=%~dp0venv\Scripts\python.exe
set URL=http://127.0.0.1:8894/

if not exist "%PYTHON%" (
    echo.
    echo Falta el entorno virtual ^(venv^). Corre una sola vez:
    echo.
    echo     python -m venv venv
    echo     venv\Scripts\pip install -r requirements.txt
    echo.
    pause
    exit /b 1
)

:menu
cls
echo ================================================
echo   Secure-Scanner - que hay conectado en tu red
echo ================================================
echo.
echo  1. Escanear ahora
echo  2. Ver que rango usaria (sin tocar la red)
echo  3. Dejar el panel corriendo (%URL%)
echo  4. Salir
echo.
echo  NOTA: en Windows no hay arp-scan, asi que se lee la tabla ARP del
echo  sistema. Eso solo muestra los equipos con los que esta maquina hablo
echo  hace poco: uno prendido y callado NO aparece.
echo.
set /p opcion="Elegi una opcion (1-4): "

if "%opcion%"=="1" goto escanear
if "%opcion%"=="2" goto probar
if "%opcion%"=="3" goto panel
if "%opcion%"=="4" goto salir
goto menu

:escanear
"%PYTHON%" scripts\escanear.py
pause
goto menu

:probar
"%PYTHON%" scripts\escanear.py --probar
pause
goto menu

:panel
start "" %URL%
"%PYTHON%" scripts\run_scanner.py
goto menu

:salir
endlocal
exit /b 0
