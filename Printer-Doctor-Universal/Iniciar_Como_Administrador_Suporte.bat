@echo off
chcp 65001 >nul
title Epson & Printer Doctor - Modo Administrador (Suporte)

set "BASEDIR=%~dp0"
if "%BASEDIR:~-1%"=="\" set "BASEDIR=%BASEDIR:~0,-1%"

echo ====================================================================
echo   Epson ^& Printer Doctor - Modo Administrador (Login de Suporte)
echo ====================================================================
echo.
echo Capturando proxy do operador atual (%USERNAME%)...
set "PROXY_EN=0"
set "PROXY_SRV="
for /f "tokens=3" %%A in ('reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v ProxyEnable 2^>nul ^| findstr /i "ProxyEnable"') do set "PROXY_EN=%%A"
for /f "tokens=2*" %%A in ('reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v ProxyServer 2^>nul ^| findstr /i "ProxyServer"') do set "PROXY_SRV=%%B"
if /i "%PROXY_EN%"=="0x1" set "PROXY_EN=1"
if /i "%PROXY_EN%"=="0x0" set "PROXY_EN=0"

echo.
echo Aguardando voce digitar o Login de Suporte / Administrador (UAC)...
echo (Nao feche esta tela ate confirmar o login.)
echo.

powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "try { Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File \"%BASEDIR%\EpsonDoctor.ps1\" -PendriveDir \"%BASEDIR%\" -TargetUser \"%USERNAME%\" -TargetProfile \"%USERPROFILE%\" -CapturedProxyEnable \"%PROXY_EN%\" -CapturedProxyServer \"%PROXY_SRV%\" -AutoMode \"Media\"' } catch { Write-Host '[CANCELADO] Permissao de administrador cancelada.' -ForegroundColor Yellow; exit 1 }"

if %ERRORLEVEL% NEQ 0 (
    echo.
    echo Permissao nao concedida. Voce pode tentar novamente ou usar "Iniciar_Epson_Doctor.bat".
    pause
)
