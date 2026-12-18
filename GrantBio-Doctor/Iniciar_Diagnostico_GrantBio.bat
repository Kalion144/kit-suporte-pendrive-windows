@echo off
chcp 65001 >nul
title GrantBio Doctor - Pendrive Portatil

set "BASEDIR=%~dp0"
if "%BASEDIR:~-1%"=="\" set "BASEDIR=%BASEDIR:~0,-1%"

echo ================================================================
echo   GrantBio Doctor - Diagnostico Portatil (e-Notariado)
echo ================================================================
echo.
echo Iniciando interface grafica... Aguarde alguns segundos.
echo (Se o Windows pedir permissao/login de suporte, faca o login.)
echo.

powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File "%BASEDIR%\GrantBioDoctor.ps1" -PendriveDir "%BASEDIR%" -TargetUser "%USERNAME%" -TargetProfile "%USERPROFILE%"

if %ERRORLEVEL% NEQ 0 (
    echo.
    echo [AVISO] O PowerShell normal retornou erro (%ERRORLEVEL%).
    echo Pode haver restricao de usuario comum nesta maquina.
    echo.
    echo Tentando solicitar permissao de Administrador (Login de Suporte / UAC)...
    echo Aguardando voce aprovar / fazer login na janela do Windows...
    echo.
    powershell.exe -NoProfile -Command "Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File \"%BASEDIR%\GrantBioDoctor.ps1\" -PendriveDir \"%BASEDIR%\" -TargetUser \"%USERNAME%\" -TargetProfile \"%USERPROFILE%\" -AutoRun'"
    if %ERRORLEVEL% NEQ 0 (
        echo.
        echo [ERRO] Nao foi possivel iniciar o PowerShell.
        echo Tente clicar com o botao direito em "Iniciar_Como_Administrador_Suporte.bat" e escolher "Executar como administrador".
        pause
    )
)
