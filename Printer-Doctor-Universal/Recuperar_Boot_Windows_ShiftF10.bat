@echo off
chcp 65001 >nul
title Recuperacao de Boot Windows 11 (Shift + F10) - Erro "Nao pode concluir a instalacao"

echo ============================================================================
echo   RECUPERACAO DE EMERGENCIA - "Nao pode concluir a instalacao do Windows"
echo   Use no Prompt de Comando (Shift + F10) COM A IMPRESSORA USB DESCONECTADA!
echo ============================================================================
echo.
echo [1] Lendo estado atual em HKLM\SYSTEM\Setup:
reg query "HKLM\SYSTEM\Setup" /v OOBEInProgress
reg query "HKLM\SYSTEM\Setup" /v SetupPhase
reg query "HKLM\SYSTEM\Setup" /v SetupType
reg query "HKLM\SYSTEM\Setup" /v SystemSetupInProgress
reg query "HKLM\SYSTEM\Setup\Status\ChildCompletion" /v setup.exe
echo.
echo Escolha uma acao:
echo   1 - Zerar flags presas em HKLM\SYSTEM\Setup (OOBEInProgress/SetupPhase/SetupType/SystemSetupInProgress = 0) e reiniciar
echo   2 - Forcar conclusao do OOBE (executar msoobe.exe)
echo   3 - Abrir Menu Azul de Recuperacao do Windows (WinRE - Restauracao / Desinstalar Atualizacoes)
echo   4 - Sair sem alterar nada
echo.
set /p OPT="Digite 1, 2, 3 ou 4 e pressione ENTER: "

if "%OPT%"=="1" (
    echo.
    echo Zerando flags em HKLM\SYSTEM\Setup...
    reg add "HKLM\SYSTEM\Setup" /v OOBEInProgress /t REG_DWORD /d 0 /f
    reg add "HKLM\SYSTEM\Setup" /v SetupPhase /t REG_DWORD /d 0 /f
    reg add "HKLM\SYSTEM\Setup" /v SetupType /t REG_DWORD /d 0 /f
    reg add "HKLM\SYSTEM\Setup" /v SystemSetupInProgress /t REG_DWORD /d 0 /f
    reg add "HKLM\SYSTEM\Setup\Status\ChildCompletion" /v setup.exe /t REG_DWORD /d 3 /f
    echo.
    echo Pronto! Desconecte o cabo USB da impressora e pressione qualquer tecla para reiniciar...
    pause
    shutdown /r /t 0
    goto :eof
)
if "%OPT%"=="2" (
    echo.
    echo Executando %windir%\system32\oobe\msoobe.exe ...
    "%windir%\system32\oobe\msoobe.exe"
    goto :eof
)
if "%OPT%"=="3" (
    echo.
    echo Reiniciando no Ambiente de Recuperacao (WinRE)...
    shutdown /r /o /f /t 0
    goto :eof
)
echo Nenhuma alteracao realizada.
pause
