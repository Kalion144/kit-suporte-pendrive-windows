@echo off
chcp 65001 >nul
title GrantBio Doctor - Modo Administrador (Suporte)

set "BASEDIR=%~dp0"
if "%BASEDIR:~-1%"=="\" set "BASEDIR=%BASEDIR:~0,-1%"

echo ================================================================
echo   GrantBio Doctor - Modo Administrador (Login de Suporte)
echo ================================================================
echo.
echo Capturando proxy do operador atual (%USERNAME%)...
set "PROXY_EN=0"
set "PROXY_SRV="
set "PROXY_OVR="
for /f "tokens=3" %%A in ('reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v ProxyEnable 2^>nul ^| findstr /i "ProxyEnable"') do set "PROXY_EN=%%A"
for /f "tokens=2*" %%A in ('reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v ProxyServer 2^>nul ^| findstr /i "ProxyServer"') do set "PROXY_SRV=%%B"
for /f "tokens=2*" %%A in ('reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v ProxyOverride 2^>nul ^| findstr /i "ProxyOverride"') do set "PROXY_OVR=%%B"
if /i "%PROXY_EN%"=="0x1" set "PROXY_EN=1"
if /i "%PROXY_EN%"=="0x0" set "PROXY_EN=0"

echo.
echo Aguardando voce digitar o Login de Suporte / Administrador na janela do Windows (UAC)...
echo (Nao feche esta tela ate confirmar o login.)
echo.

powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "try { Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File \"%BASEDIR%\GrantBioDoctor.ps1\" -PendriveDir \"%BASEDIR%\" -TargetUser \"%USERNAME%\" -TargetProfile \"%USERPROFILE%\" -CapturedProxyEnable \"%PROXY_EN%\" -CapturedProxyServer \"%PROXY_SRV%\" -CapturedProxyOverride \"%PROXY_OVR%\" -AutoRun' } catch { Write-Host '[CANCELADO] Permissao de administrador cancelada pelo usuario.' -ForegroundColor Yellow; exit 1 }"

if %ERRORLEVEL% NEQ 0 (
    echo.
    echo A permissao nao foi concedida. Voce pode tentar novamente ou abrir o "Iniciar_Diagnostico_GrantBio.bat" em modo usuario.
    pause
)
