@echo off
chcp 65001 >nul
title Epson & Printer Doctor - Pendrive Portatil

set "BASEDIR=%~dp0"
if "%BASEDIR:~-1%"=="\" set "BASEDIR=%BASEDIR:~0,-1%"

echo ====================================================================
echo   Epson ^& Printer Doctor - Auditoria e Reparo (Pendrive Portatil)
echo ====================================================================
echo.
echo Iniciando interface grafica... Aguarde alguns segundos.
echo (Quando precisar de permissao de Administrador, o Windows vai pedir
echo  seu login de suporte e o programa continuara automaticamente.)
echo.

powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File "%BASEDIR%\EpsonDoctor.ps1" -PendriveDir "%BASEDIR%" -TargetUser "%USERNAME%" -TargetProfile "%USERPROFILE%"

if %ERRORLEVEL% NEQ 0 (
    echo.
    echo [AVISO] O PowerShell normal retornou erro (%ERRORLEVEL%).
    echo Solicitando permissao de Administrador (Login de Suporte / UAC)...
    echo Aguardando voce aprovar / fazer login na janela do Windows...
    echo.
    powershell.exe -NoProfile -Command "Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File \"%BASEDIR%\EpsonDoctor.ps1\" -PendriveDir \"%BASEDIR%\" -TargetUser \"%USERNAME%\" -TargetProfile \"%USERPROFILE%\" -AutoMode \"Media\"'"
    if %ERRORLEVEL% NEQ 0 (
        echo.
        echo [ERRO] Nao foi possivel iniciar. Tente clicar com botao direito em "Iniciar_Como_Administrador_Suporte.bat" e escolher "Executar como administrador".
        pause
    )
)
