<#
.SYNOPSIS
    Epson & Printer Doctor - Ferramenta portatil (Pendrive) de auditoria completa e correcao de impressoras no Windows 10/11.
.DESCRIPTION
    Suporta 2 niveis de inspecao:
      - Inspecao Media (Rapida): foca nos problemas principais e solucoes imediatas (~5-10s)
      - Inspecao Completa (Auditoria Total): varre DriverStore, rede local, GPO, HVCI, Firewall, permissoes, USB fantasmas, Event Viewer e Setup/OOBE.
    Executa correcoes via PowerShell/CMD com backup automatico do Registro (.reg) e espera controlada por Login de Suporte (UAC).
#>
param(
    [string]$PendriveDir = "",
    [string]$TargetUser = "",
    [string]$TargetProfile = "",
    [string]$CapturedProxyEnable = "",
    [string]$CapturedProxyServer = "",
    [string]$ElevatedTask = "",
    [string]$TaskParamsFile = "",
    [string]$ResultFile = "",
    [string]$AutoMode = ""
)

$ErrorActionPreference = "SilentlyContinue"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls11 -bor [Net.SecurityProtocolType]::Tls

if ([string]::IsNullOrWhiteSpace($PendriveDir)) {
    $PendriveDir = Split-Path -Parent $MyInvocation.MyCommand.Path
}
$ScriptPath = $MyInvocation.MyCommand.Path

function Test-IsAdmin {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $pr = New-Object Security.Principal.WindowsPrincipal($id)
        return $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

$IsAdmin = Test-IsAdmin

# ==============================================================================
# EXECUTOR DE TAREFAS ELEVADAS (RODA NO POWERSHELL/CMD APOS LIBERACAO DO UAC)
# ==============================================================================
if (-not [string]::IsNullOrWhiteSpace($ElevatedTask)) {
    $log = New-Object System.Collections.ArrayList
    function Add-ExecLog($line) {
        $ts = (Get-Date).ToString("HH:mm:ss")
        [void]$log.Add("[$ts] $line")
    }

    $res = [ordered]@{
        Task    = $ElevatedTask
        Success = $false
        Summary = ""
        LogText = ""
    }

    try {
        $cfg = $null
        if ($TaskParamsFile -and (Test-Path $TaskParamsFile)) {
            $cfg = Get-Content $TaskParamsFile -Raw -Encoding UTF8 | ConvertFrom-Json
        }

        switch ($ElevatedTask) {
            "RunFixes" {
                $backupDir = Join-Path $PendriveDir "Backups"
                try {
                    if (-not (Test-Path $backupDir)) { New-Item -ItemType Directory -Path $backupDir -Force | Out-Null }
                } catch {
                    $backupDir = Join-Path $env:TEMP "EpsonDoctor_Backups"
                    New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
                }
                $stamp = (Get-Date).ToString("yyyyMMdd_HHmmss")
                Add-ExecLog "=== INICIANDO CORRECOES COMO ADMINISTRADOR ($env:USERNAME) ==="
                Add-ExecLog "Backup de seguranca do Registro em: $backupDir"

                # Backup automatico das chaves de impressao
                $b1 = Join-Path $backupDir ("Print_{0}_{1}.reg" -f $env:COMPUTERNAME, $stamp)
                $b2 = Join-Path $backupDir ("PoliciesPrinters_{0}_{1}.reg" -f $env:COMPUTERNAME, $stamp)
                cmd.exe /c "reg export `"HKLM\SYSTEM\CurrentControlSet\Control\Print`" `"$b1`" /y" 2>&1 | Out-Null
                cmd.exe /c "reg export `"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers`" `"$b2`" /y" 2>&1 | Out-Null
                Add-ExecLog "Backups .reg exportados (quando existentes)."

                # 1. Desativar WPP (Windows Protected Print) + Ready Print
                if ($cfg.FixWPP) {
                    Add-ExecLog "--- [1] Desativando Windows Protected Print (WPP) e Windows Ready Print ---"
                    $wppPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\WPP"
                    if (-not (Test-Path $wppPath)) { New-Item -Path $wppPath -Force | Out-Null }
                    New-ItemProperty -Path $wppPath -Name "WindowsProtectedPrintMode" -Value 0 -PropertyType DWord -Force | Out-Null
                    New-ItemProperty -Path $wppPath -Name "WindowsProtectedPrintGroupPolicyState" -Value 0 -PropertyType DWord -Force | Out-Null
                    Remove-ItemProperty -Path $wppPath -Name "EnabledBy" -ErrorAction SilentlyContinue
                    # Desativar gerenciamento automatico de impressora padrao (HKCU atual e registro padrao)
                    $winKey = "HKCU:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows"
                    if (Test-Path $winKey) {
                        New-ItemProperty -Path $winKey -Name "LegacyDefaultPrinterMode" -Value 1 -PropertyType DWord -Force | Out-Null
                    }
                    Add-ExecLog "OK: WPP desativado (WindowsProtectedPrintMode=0) e LegacyDefaultPrinterMode=1."
                }

                # 2. Remover PostSPUpgrade (0x000007d1) + validar winprint
                if ($cfg.Fix07d1Reg) {
                    Add-ExecLog "--- [2] Corrigindo erro 0x000007d1 (PostSPUpgrade e Print Processor winprint) ---"
                    $postSp = "HKLM:\SYSTEM\CurrentControlSet\Control\Print\PostSPUpgrade"
                    if (Test-Path $postSp) {
                        Remove-Item -Path $postSp -Recurse -Force -ErrorAction Stop
                        Add-ExecLog "OK: Chave obsoleta PostSPUpgrade removida!"
                    } else {
                        Add-ExecLog "INFO: Chave PostSPUpgrade nao estava presente."
                    }
                    $wpKey = "HKLM:\SYSTEM\CurrentControlSet\Control\Print\Environments\Windows x64\Print Processors\winprint"
                    if (-not (Test-Path $wpKey)) {
                        New-Item -Path $wpKey -Force | Out-Null
                        New-ItemProperty -Path $wpKey -Name "Driver" -Value "winprint.dll" -PropertyType String -Force | Out-Null
                        Add-ExecLog "OK: Print Processor 'winprint' restaurado no Registro."
                    } else {
                        $drvVal = (Get-ItemProperty $wpKey -ErrorAction SilentlyContinue).Driver
                        if ($drvVal -ne "winprint.dll") {
                            New-ItemProperty -Path $wpKey -Name "Driver" -Value "winprint.dll" -PropertyType String -Force | Out-Null
                            Add-ExecLog "OK: Driver do winprint corrigido para winprint.dll."
                        } else {
                            Add-ExecLog "OK: Print Processor winprint integro (winprint.dll)."
                        }
                    }
                }

                # 3. Correcoes de rede/compartilhamento (0x0000011b / 0x00000709 / 0x00000bcb)
                if ($cfg.FixSharedNet) {
                    Add-ExecLog "--- [3] Aplicando correcoes de impressora compartilhada (0x0000011b / 0x00000709 / 0x00000bcb) ---"
                    $pKey = "HKLM:\SYSTEM\CurrentControlSet\Control\Print"
                    New-ItemProperty -Path $pKey -Name "RpcAuthnLevelPrivacyEnabled" -Value 0 -PropertyType DWord -Force | Out-Null
                    $rpcKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\RPC"
                    if (-not (Test-Path $rpcKey)) { New-Item -Path $rpcKey -Force | Out-Null }
                    New-ItemProperty -Path $rpcKey -Name "RpcUseNamedPipeProtocol" -Value 1 -PropertyType DWord -Force | Out-Null
                    $papKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint"
                    if (-not (Test-Path $papKey)) { New-Item -Path $papKey -Force | Out-Null }
                    New-ItemProperty -Path $papKey -Name "RestrictDriverInstallationToAdministrators" -Value 0 -PropertyType DWord -Force | Out-Null
                    Add-ExecLog "OK: RpcAuthnLevelPrivacyEnabled=0, RpcUseNamedPipeProtocol=1, RestrictDriverInstallationToAdministrators=0."
                }

                # 4. Reset completo do Spooler + fila + servicos dependentes
                if ($cfg.FixSpooler) {
                    Add-ExecLog "--- [4] Reiniciando Spooler, limpando fila e verificando dependencias ---"
                    $stopOut = (cmd.exe /c "net stop spooler /y" 2>&1 | Out-String).Trim()
                    Add-ExecLog "net stop spooler: $stopOut"
                    Start-Sleep -Milliseconds 800
                    $printersDir = "$env:SystemRoot\System32\spool\PRINTERS"
                    if (Test-Path $printersDir) {
                        $files = @(Get-ChildItem $printersDir -Force -ErrorAction SilentlyContinue)
                        foreach ($f in $files) {
                            Remove-Item $f.FullName -Force -Recurse -ErrorAction SilentlyContinue
                        }
                        Add-ExecLog "OK: Removidos $($files.Count) arquivo(s) travado(s) em spool\PRINTERS."
                    }
                    # Garantir servicos de descoberta / Spooler automaticos
                    Set-Service -Name Spooler -StartupType Automatic -ErrorAction SilentlyContinue
                    foreach ($dep in @("RPCSS", "FDResPub", "fdPHost")) {
                        $s = Get-Service -Name $dep -ErrorAction SilentlyContinue
                        if ($s -and $s.Status -ne "Running") {
                            Start-Service -Name $dep -ErrorAction SilentlyContinue
                            Add-ExecLog "Servico auxiliar iniciado: $dep"
                        }
                    }
                    $startOut = (cmd.exe /c "net start spooler" 2>&1 | Out-String).Trim()
                    Add-ExecLog "net start spooler: $startOut"
                }

                # 5. Desativar SNMP Status em portas TCP/IP (fix definitivo de Epson/HP Offline falso)
                if ($cfg.FixSnmpOffline) {
                    Add-ExecLog "--- [5] Corrigindo falso 'Offline' (desativando SNMP em portas TCP/IP) ---"
                    $ports = @(Get-PrinterPort -ErrorAction SilentlyContinue | Where-Object { $_.PrinterHostAddress })
                    $fixedSnmp = 0
                    foreach ($pt in $ports) {
                        $regPort = "HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors\Standard TCP/IP Port\Ports\$($pt.Name)"
                        if (Test-Path $regPort) {
                            $cur = (Get-ItemProperty $regPort -ErrorAction SilentlyContinue).SNMP_Enabled
                            if ($null -eq $cur -or $cur -ne 0) {
                                Set-ItemProperty -Path $regPort -Name "SNMP Enabled" -Value 0 -ErrorAction SilentlyContinue
                                New-ItemProperty -Path $regPort -Name "SNMP Enabled" -Value 0 -PropertyType DWord -Force -ErrorAction SilentlyContinue | Out-Null
                                Add-ExecLog "OK: SNMP desativado na porta $($pt.Name) (IP $($pt.PrinterHostAddress))."
                                $fixedSnmp++
                            }
                        }
                    }
                    if ($fixedSnmp -gt 0) {
                        Restart-Service -Name Spooler -Force -ErrorAction SilentlyContinue
                        Add-ExecLog "Spooler reiniciado apos ajuste de SNMP em $fixedSnmp porta(s)."
                    } else {
                        Add-ExecLog "INFO: Nenhuma porta TCP/IP com SNMP ativo encontrada."
                    }
                }

                # 6. Limpeza profunda de drivers/pacotes Epson travados (e1wf1cge.inf / DriverStore)
                if ($cfg.PurgeEpsonDrivers) {
                    Add-ExecLog "--- [6] LIMPEZA PROFUNDA de filas e pacotes Epson travados no DriverStore ---"
                    Add-ExecLog "Parando processos Epson e Spooler..."
                    Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match "^E_|Epson|EPW|EEventManager" } | Stop-Process -Force -ErrorAction SilentlyContinue
                    # Remover filas Epson com problema
                    $epPrinters = @(Get-Printer -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "EPSON" -or $_.DriverName -match "EPSON" })
                    foreach ($ep in $epPrinters) {
                        Add-ExecLog "Removendo fila: $($ep.Name) (Porta: $($ep.PortName), Driver: $($ep.DriverName))"
                        Remove-Printer -Name $ep.Name -ErrorAction SilentlyContinue
                    }
                    Restart-Service -Name Spooler -Force -ErrorAction SilentlyContinue
                    Start-Sleep -Seconds 1

                    # Remover drivers Epson registrados
                    $epDrivers = @(Get-PrinterDriver -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "EPSON" })
                    foreach ($ed in $epDrivers) {
                        Add-ExecLog "Removendo driver registrado: $($ed.Name)"
                        Remove-PrinterDriver -Name $ed.Name -RemoveFromDriverStore -ErrorAction SilentlyContinue
                    }

                    # Parar Spooler e remover pacotes Epson (oemXX.inf) do DriverStore via pnputil
                    cmd.exe /c "net stop spooler /y" 2>&1 | Out-Null
                    Start-Sleep -Milliseconds 600
                    $pnpRaw = (pnputil.exe /enum-drivers 2>&1 | Out-String)
                    $blocks = $pnpRaw -split "(\r?\n){2,}"
                    $removedInfs = 0
                    foreach ($blk in $blocks) {
                        if ($blk -match "EPSON|Seiko Epson|e1wf" -and $blk -match "(oem\d+\.inf)") {
                            $oemInf = $Matches[1]
                            $delOut = (pnputil.exe /delete-driver $oemInf /uninstall /force 2>&1 | Out-String).Trim()
                            Add-ExecLog "pnputil /delete-driver $oemInf /uninstall /force => $($delOut -replace '\r?\n',' | ')"
                            $removedInfs++
                        }
                    }
                    Add-ExecLog "Pacotes Epson processados no DriverStore: $removedInfs"
                    cmd.exe /c "net start spooler" 2>&1 | Out-Null
                    Add-ExecLog "OK: Limpeza profunda concluida! Desconecte o cabo USB antes de rodar o instalador offline da Epson."
                }

                # 7. Converter porta WSD -> Standard TCP/IP (se IP informado)
                if ($cfg.ConvertWsdToIp -and $cfg.TargetPrinterName -and $cfg.TargetPrinterIp) {
                    Add-ExecLog "--- [7] Convertendo '$($cfg.TargetPrinterName)' para Porta TCP/IP Padrao ($($cfg.TargetPrinterIp)) ---"
                    $portName = "IP_$($cfg.TargetPrinterIp)"
                    $existing = Get-PrinterPort -Name $portName -ErrorAction SilentlyContinue
                    if (-not $existing) {
                        Add-PrinterPort -Name $portName -PrinterHostAddress $cfg.TargetPrinterIp -PortNumber 9100 -ErrorAction Stop
                        Add-ExecLog "OK: Porta criada: $portName (RAW 9100)."
                    }
                    $regPort = "HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors\Standard TCP/IP Port\Ports\$portName"
                    if (Test-Path $regPort) {
                        New-ItemProperty -Path $regPort -Name "SNMP Enabled" -Value 0 -PropertyType DWord -Force -ErrorAction SilentlyContinue | Out-Null
                    }
                    Set-Printer -Name $cfg.TargetPrinterName -PortName $portName -ErrorAction Stop
                    Restart-Service -Name Spooler -Force -ErrorAction SilentlyContinue
                    Add-ExecLog "OK: Impressora '$($cfg.TargetPrinterName)' migrada da porta WSD para $portName (SNMP desativado)!"
                }

                # 8. Fila de teste com driver nativo Microsoft (isolamento 0x000007d1)
                if ($cfg.InstallTestDriver) {
                    Add-ExecLog "--- [8] Instalando fila de teste com driver nativo Microsoft (isolamento 0x000007d1) ---"
                    $targetPort = $cfg.TestPort
                    if ([string]::IsNullOrWhiteSpace($targetPort)) {
                        $usbP = Get-PrinterPort -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "^USB00" } | Select-Object -First 1
                        if ($usbP) { $targetPort = $usbP.Name }
                    }
                    if ([string]::IsNullOrWhiteSpace($targetPort)) {
                        Add-ExecLog "AVISO: Nenhuma porta USB00x ou IP selecionada para teste."
                    } else {
                        $drvCandidates = @("Microsoft PCL6 Class Driver", "Microsoft IPP Class Driver", "Generic / Text Only")
                        $chosenDrv = $null
                        foreach ($cand in $drvCandidates) {
                            $has = Get-PrinterDriver -Name $cand -ErrorAction SilentlyContinue
                            if (-not $has) {
                                Add-PrinterDriver -Name $cand -ErrorAction SilentlyContinue
                                $has = Get-PrinterDriver -Name $cand -ErrorAction SilentlyContinue
                            }
                            if ($has) { $chosenDrv = $cand; break }
                        }
                        if ($chosenDrv) {
                            $testName = "TESTE_DIAGNOSTICO_IMPRESSORA"
                            Remove-Printer -Name $testName -ErrorAction SilentlyContinue
                            Add-Printer -Name $testName -DriverName $chosenDrv -PortName $targetPort -ErrorAction Stop
                            Add-ExecLog "OK: Fila '$testName' criada na porta '$targetPort' usando '$chosenDrv'!"
                            Add-ExecLog "Se imprimir pagina de teste por ela, o Windows/USB esta OK e o problema era o pacote de driver da fabricante."
                        } else {
                            Add-ExecLog "ERRO: Nenhum driver nativo Microsoft (PCL6/IPP) pode ser carregado — subsistema de impressao do Windows corrompido (rode SFC/DISM)."
                        }
                    }
                }

                # 9. Corrigir flags de Setup/OOBE travadas antes de reiniciar
                if ($cfg.FixSetupFlags) {
                    Add-ExecLog "--- [9] Verificando e zerando flags presas em HKLM\SYSTEM\Setup ---"
                    $setupKey = "HKLM:\SYSTEM\Setup"
                    foreach ($v in @("OOBEInProgress", "SetupPhase", "SetupType", "SystemSetupInProgress")) {
                        $cur = (Get-ItemProperty $setupKey -Name $v -ErrorAction SilentlyContinue).$v
                        if ($null -ne $cur -and $cur -ne 0) {
                            Set-ItemProperty -Path $setupKey -Name $v -Value 0 -ErrorAction SilentlyContinue
                            Add-ExecLog "OK: $v alterado de $cur para 0 (previne erro 'Nao pode concluir a instalacao do Windows' no boot)."
                        }
                    }
                }

                $res.Success = $true
                $res.Summary = "Correcoes selecionadas executadas com sucesso! Veja o log detalhado no Console PowerShell/CMD."
            }

            "ProvisionPrinter" {
                $backupDir = Join-Path $PendriveDir "Backups"
                try { if (-not (Test-Path $backupDir)) { New-Item -ItemType Directory -Path $backupDir -Force | Out-Null } } catch {
                    $backupDir = Join-Path $env:TEMP "PrinterDoctor_Backups"
                    New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
                }
                $stamp = (Get-Date).ToString("yyyyMMdd_HHmmss")
                $b1 = Join-Path $backupDir ("Print_PreInstall_{0}_{1}.reg" -f $env:COMPUTERNAME, $stamp)
                cmd.exe /c "reg export `"HKLM\SYSTEM\CurrentControlSet\Control\Print`" `"$b1`" /y" 2>&1 | Out-Null

                $pName     = [string]$cfg.PrinterName
                $connMode  = [string]$cfg.ConnMode     # USB | TCPIP | IPP
                $portOrIp  = [string]$cfg.PortOrIp
                $drvSource = [string]$cfg.DriverSource # AUTO | INBOX | LOCAL_INF | LOCAL_EXE | LOCAL_CAB | WEB_URL | MS_CATALOG_GUID
                $drvValue  = [string]$cfg.DriverValue
                $drvHint   = [string]$cfg.DriverHint
                $isDom     = [bool]$cfg.IsDomain
                $proxySrv  = [string]$cfg.ProxyServer
                $proxyEn   = [string]$cfg.ProxyEnable

                if ([string]::IsNullOrWhiteSpace($pName)) { $pName = "Impressora_Pronta" }
                Add-ExecLog "=== PROVISIONAMENTO AUTOMATICO UNIVERSAL (PRONTA PARA USO FINAL) ==="
                Add-ExecLog "Impressora: '$pName' | Conexao: $connMode ($portOrIp) | Dominio: $isDom"
                Add-ExecLog "Fonte do Driver: $drvSource | Valor: $drvValue | Hint: $drvHint"

                # 1. Pre-correcoes do sistema (WPP, PostSPUpgrade, winprint, Spooler)
                if ($cfg.PreFixSystem) {
                    Add-ExecLog "--- [1/5] Aplicando pre-correcoes (WPP, Ready Print, PostSPUpgrade, winprint, Spooler) ---"
                    $wppPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\WPP"
                    if (-not (Test-Path $wppPath)) { New-Item -Path $wppPath -Force | Out-Null }
                    New-ItemProperty -Path $wppPath -Name "WindowsProtectedPrintMode" -Value 0 -PropertyType DWord -Force | Out-Null
                    New-ItemProperty -Path $wppPath -Name "WindowsProtectedPrintGroupPolicyState" -Value 0 -PropertyType DWord -Force | Out-Null
                    $postSp = "HKLM:\SYSTEM\CurrentControlSet\Control\Print\PostSPUpgrade"
                    if (Test-Path $postSp) { Remove-Item -Path $postSp -Recurse -Force -ErrorAction SilentlyContinue; Add-ExecLog "PostSPUpgrade removida." }
                    $wpKey = "HKLM:\SYSTEM\CurrentControlSet\Control\Print\Environments\Windows x64\Print Processors\winprint"
                    if (-not (Test-Path $wpKey)) { New-Item -Path $wpKey -Force | Out-Null }
                    New-ItemProperty -Path $wpKey -Name "Driver" -Value "winprint.dll" -PropertyType String -Force | Out-Null
                    Set-Service -Name Spooler -StartupType Automatic -ErrorAction SilentlyContinue
                    Restart-Service -Name Spooler -Force -ErrorAction SilentlyContinue
                    Start-Sleep -Milliseconds 900
                    Add-ExecLog "OK: Subsistema de impressao preparado."
                }

                # 2. Limpar filas quebradas/duplicadas antigas da mesma impressora (se marcado)
                if ($cfg.CleanOldBroken) {
                    Add-ExecLog "--- [2/5] Limpando filas quebradas/duplicadas anteriores ---"
                    $existingPrinters = @(Get-Printer -ErrorAction SilentlyContinue)
                    foreach ($ep in $existingPrinters) {
                        $sameName = ($ep.Name -eq $pName)
                        $brokenSamePort = ([string]::IsNullOrWhiteSpace($ep.DriverName) -and ($ep.PortName -eq $portOrIp -or ($portOrIp -and $ep.PortName -like "*$portOrIp*")))
                        if ($sameName -or $brokenSamePort) {
                            Add-ExecLog "Removendo fila antiga/quebrada: $($ep.Name) (Porta: $($ep.PortName))"
                            Remove-Printer -Name $ep.Name -ErrorAction SilentlyContinue
                        }
                    }
                }

                # 3. Preparar Porta (USB, Standard TCP/IP 9100 com SNMP=0, ou IPP 631)
                Add-ExecLog "--- [3/5] Preparando porta de comunicacao ($connMode) ---"
                $finalPort = $portOrIp
                if ($connMode -eq "TCPIP") {
                    if ($portOrIp -notmatch "^\d{1,3}(\.\d{1,3}){3}$") { throw "Informe um IP valido para conexao Rede TCP/IP (ex.: 192.168.0.50)." }
                    $finalPort = "IP_$portOrIp"
                    $pEx = Get-PrinterPort -Name $finalPort -ErrorAction SilentlyContinue
                    if (-not $pEx) {
                        Add-PrinterPort -Name $finalPort -PrinterHostAddress $portOrIp -PortNumber 9100 -ErrorAction Stop
                        Add-ExecLog "OK: Porta Standard TCP/IP criada: $finalPort (RAW 9100)."
                    } else {
                        Add-ExecLog "INFO: Reutilizando porta existente $finalPort."
                    }
                    $regPort = "HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors\Standard TCP/IP Port\Ports\$finalPort"
                    if (Test-Path $regPort) {
                        New-ItemProperty -Path $regPort -Name "SNMP Enabled" -Value 0 -PropertyType DWord -Force -ErrorAction SilentlyContinue | Out-Null
                        Add-ExecLog "OK: SNMP Status desativado em $finalPort (evita falso 'Offline')."
                    }
                } elseif ($connMode -eq "IPP") {
                    if ($portOrIp -match "^\d{1,3}(\.\d{1,3}){3}$") {
                        $finalPort = "http://${portOrIp}:631/ipp/print"
                    }
                    $pEx = Get-PrinterPort -Name $finalPort -ErrorAction SilentlyContinue
                    if (-not $pEx) {
                        Add-PrinterPort -Name $finalPort -ErrorAction SilentlyContinue
                        Add-ExecLog "Porta IPP configurada: $finalPort"
                    }
                } else {
                    # USB
                    if ([string]::IsNullOrWhiteSpace($finalPort)) {
                        $uPort = Get-PrinterPort -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "^USB00" } | Select-Object -First 1
                        if ($uPort) { $finalPort = $uPort.Name }
                    }
                    if ([string]::IsNullOrWhiteSpace($finalPort)) {
                        throw "Nenhuma porta USB00x detectada. Conecte o cabo USB da impressora ligada e tente novamente."
                    }
                    Add-ExecLog "OK: Porta USB selecionada: $finalPort"
                }

                # 4. Baixar (se web) e Instalar Driver no DriverStore + Spooler
                Add-ExecLog "--- [4/5] Obtendo e instalando o driver ($drvSource) ---"
                $cacheRoot = Join-Path $PendriveDir "Drivers\Cache_Web"
                try { if (-not (Test-Path $cacheRoot)) { New-Item -ItemType Directory -Path $cacheRoot -Force | Out-Null } } catch {
                    $cacheRoot = Join-Path $env:TEMP "PrinterDoctor_Cache"
                    New-Item -ItemType Directory -Path $cacheRoot -Force | Out-Null
                }

                function Get-WebFileWithProxy($url, $destFile) {
                    $reqP = @{ Uri = $url; OutFile = $destFile; UseBasicParsing = $true; TimeoutSec = 120 }
                    if ($proxyEn -eq "1" -and -not [string]::IsNullOrWhiteSpace($proxySrv)) {
                        $pu = if ($proxySrv -notmatch "^https?://") { "http://$proxySrv" } else { $proxySrv }
                        $reqP["Proxy"] = $pu
                        $reqP["ProxyUseDefaultCredentials"] = $true
                        Add-ExecLog "Baixando via proxy ($pu): $url"
                    } else {
                        Add-ExecLog "Baixando direto: $url"
                    }
                    Invoke-WebRequest @reqP -ErrorAction Stop
                }

                function Install-InfAndFindDriverName($infPath, $hintName) {
                    $before = @(Get-PrinterDriver -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name)
                    $pnpOut = (pnputil.exe /add-driver "$infPath" /install 2>&1 | Out-String).Trim()
                    Add-ExecLog "pnputil /add-driver $(Split-Path -Leaf $infPath) => $($pnpOut -replace '\r?\n',' | ')"

                    # Extrair nomes de modelos do arquivo INF
                    $candidates = New-Object System.Collections.ArrayList
                    if ($hintName) { [void]$candidates.Add($hintName) }
                    try {
                        $infLines = Get-Content $infPath -ErrorAction SilentlyContinue
                        foreach ($ln in $infLines) {
                            if ($ln -match '^\s*"([^"]{4,90})"\s*=\s*[^,]+,') {
                                $mName = $Matches[1].Trim()
                                if ($mName -notmatch "^%|Provider|Manufacturer|Disk" -and -not $candidates.Contains($mName)) {
                                    [void]$candidates.Add($mName)
                                }
                            }
                        }
                    } catch {}

                    foreach ($cand in $candidates) {
                        try {
                            Add-PrinterDriver -Name $cand -ErrorAction Stop
                            Add-ExecLog "OK: Driver registrado via INF: $cand"
                            return $cand
                        } catch {}
                    }
                    # Conferir se apareceu algum driver novo no Spooler
                    $after = @(Get-PrinterDriver -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name)
                    $newDrvs = @($after | Where-Object { $before -notcontains $_ })
                    if ($newDrvs.Count -gt 0) {
                        Add-ExecLog "OK: Novo driver detectado no Spooler: $($newDrvs[0])"
                        return $newDrvs[0]
                    }
                    return $null
                }

                $installedDriverName = $null
                $guiExeLaunched = $false

                try {
                    if ($drvSource -eq "MS_CATALOG_GUID" -and $drvValue) {
                        Add-ExecLog "Consultando link oficial .cab no Microsoft Update Catalog (GUID: $drvValue)..."
                        $body = "updateIDs=" + [Uri]::EscapeDataString("[{`"size`":0,`"languages`":`"`",`"uidInfo`":`"$drvValue`",`"updateID`":`"$drvValue`"}]")
                        $dlP = @{ Uri = "https://www.catalog.update.microsoft.com/DownloadDialog.aspx"; Method = "Post"; Body = $body; ContentType = "application/x-www-form-urlencoded"; UseBasicParsing = $true; TimeoutSec = 20 }
                        if ($proxyEn -eq "1" -and $proxySrv) {
                            $pu = if ($proxySrv -notmatch "^https?://") { "http://$proxySrv" } else { $proxySrv }
                            $dlP["Proxy"] = $pu; $dlP["ProxyUseDefaultCredentials"] = $true
                        }
                        $dlResp = Invoke-WebRequest @dlP -ErrorAction Stop
                        $cabUrls = @([regex]::Matches($dlResp.Content, "https?://[^'`"\s]+\.cab") | ForEach-Object { $_.Value } | Select-Object -Unique)
                        if ($cabUrls.Count -eq 0) { throw "Nenhum arquivo .cab retornado pelo Catalogo da Microsoft para este GUID." }
                        $cabUrl = $cabUrls[0]
                        $cabName = Split-Path -Leaf ([Uri]$cabUrl).AbsolutePath
                        $subDir = Join-Path $cacheRoot ("MSCat_" + $drvValue.Substring(0,8))
                        if (-not (Test-Path $subDir)) { New-Item -ItemType Directory -Path $subDir -Force | Out-Null }
                        $cabLocal = Join-Path $subDir $cabName
                        if (-not (Test-Path $cabLocal)) {
                            Get-WebFileWithProxy $cabUrl $cabLocal
                            Add-ExecLog "OK: .cab salvo em cache do pendrive: $cabLocal"
                        } else {
                            Add-ExecLog "OK: Usando .cab ja em cache no pendrive: $cabLocal"
                        }
                        $extDir = Join-Path $subDir "extracted"
                        if (-not (Test-Path $extDir)) { New-Item -ItemType Directory -Path $extDir -Force | Out-Null }
                        cmd.exe /c "expand.exe `"$cabLocal`" -F:* `"$extDir`"" 2>&1 | Out-Null
                        $infs = @(Get-ChildItem $extDir -Recurse -Filter "*.inf" -ErrorAction SilentlyContinue)
                        foreach ($inf in $infs) {
                            $got = Install-InfAndFindDriverName $inf.FullName $drvHint
                            if ($got) { $installedDriverName = $got; break }
                        }
                    } elseif ($drvSource -eq "WEB_URL" -and $drvValue) {
                        $fname = Split-Path -Leaf ([Uri]$drvValue).AbsolutePath
                        if ([string]::IsNullOrWhiteSpace($fname)) { $fname = "driver_download.exe" }
                        $localFile = Join-Path $cacheRoot $fname
                        if (-not (Test-Path $localFile)) {
                            Get-WebFileWithProxy $drvValue $localFile
                            Add-ExecLog "OK: Driver baixado e salvo no cache do pendrive: $localFile"
                        } else {
                            Add-ExecLog "OK: Reutilizando instalador ja baixado no pendrive: $localFile"
                        }
                        $drvValue = $localFile
                        if ($localFile -match "\.cab$") { $drvSource = "LOCAL_CAB" }
                        elseif ($localFile -match "\.zip$") { $drvSource = "LOCAL_ZIP" }
                        else { $drvSource = "LOCAL_EXE" }
                    }

                    if ($drvSource -eq "LOCAL_CAB" -and (Test-Path $drvValue)) {
                        $extDir = Join-Path $env:TEMP ("pdoc_cab_" + [Guid]::NewGuid().ToString("N").Substring(0,8))
                        New-Item -ItemType Directory -Path $extDir -Force | Out-Null
                        cmd.exe /c "expand.exe `"$drvValue`" -F:* `"$extDir`"" 2>&1 | Out-Null
                        $infs = @(Get-ChildItem $extDir -Recurse -Filter "*.inf" -ErrorAction SilentlyContinue)
                        foreach ($inf in $infs) {
                            $got = Install-InfAndFindDriverName $inf.FullName $drvHint
                            if ($got) { $installedDriverName = $got; break }
                        }
                    } elseif ($drvSource -eq "LOCAL_ZIP" -and (Test-Path $drvValue)) {
                        $extDir = Join-Path $env:TEMP ("pdoc_zip_" + [Guid]::NewGuid().ToString("N").Substring(0,8))
                        Expand-Archive -Path $drvValue -DestinationPath $extDir -Force -ErrorAction Stop
                        $infs = @(Get-ChildItem $extDir -Recurse -Filter "*.inf" -ErrorAction SilentlyContinue)
                        foreach ($inf in $infs) {
                            $got = Install-InfAndFindDriverName $inf.FullName $drvHint
                            if ($got) { $installedDriverName = $got; break }
                        }
                    } elseif ($drvSource -eq "LOCAL_INF" -and (Test-Path $drvValue)) {
                        $installedDriverName = Install-InfAndFindDriverName $drvValue $drvHint
                    } elseif ($drvSource -eq "LOCAL_EXE" -and (Test-Path $drvValue)) {
                        # Tenta extrair .inf com 7-Zip/tar primeiro para instalacao silenciosa; se nao extrair, executa o .exe
                        $extDir = Join-Path $env:TEMP ("pdoc_exe_" + [Guid]::NewGuid().ToString("N").Substring(0,8))
                        New-Item -ItemType Directory -Path $extDir -Force | Out-Null
                        $extractedInf = $null
                        $sevenZip = @("$env:ProgramFiles\7-Zip\7z.exe", "${env:ProgramFiles(x86)}\7-Zip\7z.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
                        if ($sevenZip) {
                            Add-ExecLog "Tentando extrair .inf de $(Split-Path -Leaf $drvValue) usando 7-Zip para instalacao silenciosa..."
                            & $sevenZip x "$drvValue" "-o$extDir" -y 2>&1 | Out-Null
                        } else {
                            Add-ExecLog "Tentando extrair .inf de $(Split-Path -Leaf $drvValue) usando tar nativo do Windows..."
                            tar.exe -xf "$drvValue" -C "$extDir" 2>&1 | Out-Null
                        }
                        $infs = @(Get-ChildItem $extDir -Recurse -Filter "*.inf" -ErrorAction SilentlyContinue)
                        if ($infs.Count -gt 0) {
                            Add-ExecLog "OK: Extraidos $($infs.Count) arquivo(s) .inf! Instalando silenciosamente via pnputil..."
                            foreach ($inf in $infs) {
                                $got = Install-InfAndFindDriverName $inf.FullName $drvHint
                                if ($got) { $installedDriverName = $got; break }
                            }
                        } else {
                            Add-ExecLog "Pacote .exe proprietario (nao extraivel diretamente). Iniciando instalador oficial como Administrador..."
                            $beforeExe = @(Get-PrinterDriver -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name)
                            $ep = Start-Process -FilePath $drvValue -PassThru
                            $ep.WaitForExit()
                            $guiExeLaunched = $true
                            $afterExe = @(Get-PrinterDriver -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name)
                            $addedExe = @($afterExe | Where-Object { $beforeExe -notcontains $_ })
                            if ($addedExe.Count -gt 0) {
                                $installedDriverName = $addedExe[0]
                                Add-ExecLog "OK: Driver instalado pelo executavel: $installedDriverName"
                            } elseif ($drvHint -and (Get-PrinterDriver -Name $drvHint -ErrorAction SilentlyContinue)) {
                                $installedDriverName = $drvHint
                            }
                        }
                    } elseif ($drvSource -eq "INBOX" -and $drvValue) {
                        $has = Get-PrinterDriver -Name $drvValue -ErrorAction SilentlyContinue
                        if (-not $has) { Add-PrinterDriver -Name $drvValue -ErrorAction Stop }
                        $installedDriverName = $drvValue
                        Add-ExecLog "OK: Driver nativo do Windows pronto: $installedDriverName"
                    }
                } catch {
                    Add-ExecLog "AVISO: Falha na etapa do driver principal ($($_.Exception.Message))."
                }

                # Funcao helper para fallback nativo seguro em Dominio
                function Get-SafeInboxDriver($mode) {
                    $cands = if ($mode -eq "IPP") {
                        @("Microsoft IPP Class Driver", "Microsoft PCL6 Class Driver", "Microsoft PS Class Driver")
                    } else {
                        @("Microsoft PCL6 Class Driver", "Microsoft IPP Class Driver", "Microsoft PS Class Driver")
                    }
                    foreach ($c in $cands) {
                        $h = Get-PrinterDriver -Name $c -ErrorAction SilentlyContinue
                        if (-not $h) { Add-PrinterDriver -Name $c -ErrorAction SilentlyContinue; $h = Get-PrinterDriver -Name $c -ErrorAction SilentlyContinue }
                        if ($h) { return $c }
                    }
                    return $null
                }

                if (-not $installedDriverName) {
                    if ($cfg.AutoFallback) {
                        $installedDriverName = Get-SafeInboxDriver $connMode
                        Add-ExecLog "FALLBACK AUTOMATICO (Dominio/Compatibilidade): selecionado '$installedDriverName'."
                    } else {
                        throw "Nao foi possivel instalar o driver selecionado e o fallback automatico esta desmarcado."
                    }
                }

                # 5. Criar fila + validar (se der 0x000007d1 em Dominio, aplica fallback automatico!) + A4 + Online + Padrao + Pagina de Teste
                Add-ExecLog "--- [5/5] Criando impressora '$pName', configurando A4, Online e Padrao ---"
                $printerCreated = $false
                try {
                    Remove-Printer -Name $pName -ErrorAction SilentlyContinue
                    Add-Printer -Name $pName -DriverName $installedDriverName -PortName $finalPort -ErrorAction Stop
                    # Validar imediatamente se abre configuracao sem erro 0x000007d1!
                    $cfgCheck = Get-PrintConfiguration -PrinterName $pName -ErrorAction Stop
                    $printerCreated = $true
                    Add-ExecLog "OK: Impressora '$pName' criada e validada sem erro 0x000007d1! Driver: '$installedDriverName' | Porta: '$finalPort'."
                } catch {
                    Add-ExecLog "ERRO ao vincular/validar '$installedDriverName' (possivel bloqueio de Dominio / 0x000007d1): $($_.Exception.Message)"
                    if ($cfg.AutoFallback) {
                        $fbDrv = Get-SafeInboxDriver $connMode
                        if ($fbDrv -and $fbDrv -ne $installedDriverName) {
                            Add-ExecLog "Acionando FALLBACK AUTOMATICO para driver compativel com Dominio: '$fbDrv'..."
                            Remove-Printer -Name $pName -ErrorAction SilentlyContinue
                            Add-Printer -Name $pName -DriverName $fbDrv -PortName $finalPort -ErrorAction Stop
                            $installedDriverName = $fbDrv
                            $printerCreated = $true
                            Add-ExecLog "OK: Impressora '$pName' criada com sucesso via fallback '$fbDrv'!"
                        } else {
                            throw $_
                        }
                    } else {
                        throw $_
                    }
                }

                if ($printerCreated) {
                    if ($cfg.SetA4AndDefault) {
                        try {
                            Set-PrintConfiguration -PrinterName $pName -PaperSize A4 -ErrorAction SilentlyContinue
                            Add-ExecLog "OK: Tamanho de papel definido para A4."
                        } catch {}
                        try {
                            $wmiPr = Get-CimInstance Win32_Printer -Filter ("Name='" + ($pName -replace "'","''") + "'") -ErrorAction SilentlyContinue
                            if ($wmiPr) {
                                if ($wmiPr.WorkOffline) { Set-CimInstance -InputObject $wmiPr -Property @{ WorkOffline = $false } -ErrorAction SilentlyContinue }
                                Invoke-CimMethod -InputObject $wmiPr -MethodName Resume -ErrorAction SilentlyContinue | Out-Null
                                Invoke-CimMethod -InputObject $wmiPr -MethodName SetDefaultPrinter -ErrorAction SilentlyContinue | Out-Null
                            }
                            cmd.exe /c "rundll32 printui.dll,PrintUIEntry /y /n `"$pName`"" 2>&1 | Out-Null
                            Add-ExecLog "OK: Impressora garantida ONLINE, sem pausa e definida como PADRAO."
                        } catch {}
                    }
                    if ($cfg.PrintTestPage) {
                        Add-ExecLog "Enviando Pagina de Teste do Windows para '$pName'..."
                        Start-Process -FilePath "rundll32.exe" -ArgumentList "printui.dll,PrintUIEntry /k /n `"$pName`""
                        Add-ExecLog "OK: Pagina de teste enviada!"
                    }
                }

                $res.Success = $true
                $res.Summary = "Impressora '$pName' instalada e PRONTA PARA USO FINAL! Driver: $installedDriverName | Porta: $finalPort"
            }

            "RunSfcDism" {
                Add-ExecLog "Abrindo janela CMD elevada para executar DISM + SFC /scannow (processo demora 5 a 15 minutos)..."
                $cmdStr = "/k title Reparo de Integridade do Windows (DISM + SFC) & echo === [1/2] Executando DISM /Online /Cleanup-Image /RestoreHealth === & DISM /Online /Cleanup-Image /RestoreHealth & echo. & echo === [2/2] Executando SFC /scannow === & sfc /scannow & echo. & echo === CONCLUIDO! Reinicie o PC se houver reparos. ==="
                Start-Process -FilePath "cmd.exe" -ArgumentList $cmdStr
                $res.Success = $true
                $res.Summary = "Janela elevada do CMD aberta executando DISM + SFC /scannow."
            }

            "RunDriverInstaller" {
                if ($cfg -and $cfg.InstallerPath -and (Test-Path $cfg.InstallerPath)) {
                    Add-ExecLog "Parando processos Epson travados e reiniciando Spooler antes de iniciar o instalador..."
                    Restart-Service -Name Spooler -Force -ErrorAction SilentlyContinue
                    Add-ExecLog "Executando instalador como Administrador: $($cfg.InstallerPath)"
                    if ($cfg.InstallerPath -match "\.inf$") {
                        $out = (pnputil.exe /add-driver "$($cfg.InstallerPath)" /install 2>&1 | Out-String).Trim()
                        Add-ExecLog "pnputil /add-driver => $out"
                        $res.Summary = "Driver INF adicionado via pnputil."
                    } else {
                        Start-Process -FilePath $cfg.InstallerPath
                        $res.Summary = "Instalador iniciado como Administrador: $(Split-Path -Leaf $cfg.InstallerPath)"
                    }
                    $res.Success = $true
                } else {
                    $res.Summary = "Arquivo de instalador nao encontrado."
                }
            }

            "AdminAuditExtra" {
                Add-ExecLog "=== AUDITORIA EXTRA (MODO ADMINISTRADOR) ==="
                Add-ExecLog "--- PrintService/Admin (ultimos 25 erros/avisos) ---"
                try {
                    $evts = Get-WinEvent -LogName "Microsoft-Windows-PrintService/Admin" -MaxEvents 25 -ErrorAction Stop |
                        Where-Object { $_.LevelDisplayName -match "Erro|Error|Aviso|Warning|Cr" }
                    if ($evts) {
                        foreach ($e in $evts) {
                            $m = ($e.Message -replace "\r?\n", " ")
                            if ($m.Length -gt 240) { $m = $m.Substring(0, 240) + "..." }
                            Add-ExecLog ("{0:dd/MM HH:mm:ss} [ID {1} - {2}] {3}" -f $e.TimeCreated, $e.Id, $e.LevelDisplayName, $m)
                        }
                    } else {
                        Add-ExecLog "Nenhum erro recente em PrintService/Admin."
                    }
                } catch {
                    Add-ExecLog "Log PrintService/Admin indisponivel ou vazio: $($_.Exception.Message)"
                }

                Add-ExecLog ""
                Add-ExecLog "--- Pacotes de Impressora no DriverStore (pnputil) ---"
                $pnp = (pnputil.exe /enum-drivers 2>&1 | Out-String)
                $blocks = $pnp -split "(\r?\n){2,}"
                foreach ($b in $blocks) {
                    if ($b -match "Printer|Impress|EPSON|Brother|Canon|HP |Kyocera|Ricoh|Samsung|Lexmark|e1wf") {
                        Add-ExecLog ($b.Trim() -replace "\r?\n", " | ")
                    }
                }

                Add-ExecLog ""
                Add-ExecLog "--- GPO / Politicas de Impressao e Dispositivos ---"
                foreach ($rp in @(
                    "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers",
                    "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\WPP",
                    "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint",
                    "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\RPC",
                    "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions"
                )) {
                    if (Test-Path $rp) {
                        $props = Get-ItemProperty $rp -ErrorAction SilentlyContinue
                        $kv = ($props.PSObject.Properties | Where-Object { $_.Name -notmatch "^PS" } | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join "; "
                        Add-ExecLog "$rp => $kv"
                    }
                }
                $res.Success = $true
                $res.Summary = "Auditoria administrativa profunda concluida."
            }
        }
    } catch {
        $res.Success = $false
        $res.Summary = "Erro durante execucao elevada: $($_.Exception.Message)"
        Add-ExecLog "ERRO: $($_.Exception.ToString())"
    }

    $res.LogText = ($log -join "`r`n")
    if ($ResultFile) {
        try { $res | ConvertTo-Json -Depth 5 | Set-Content -Path $ResultFile -Encoding UTF8 } catch {}
    }
    exit 0
}

# ==============================================================================
# INTERFACE GRAFICA WINFORMS
# ==============================================================================
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

if ([string]::IsNullOrWhiteSpace($TargetUser))    { $TargetUser = $env:USERNAME }
if ([string]::IsNullOrWhiteSpace($TargetProfile)) { $TargetProfile = $env:USERPROFILE }

function Get-CurrentIEProxy {
    try {
        $k = Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction SilentlyContinue
        return [ordered]@{ Enable = [string]$k.ProxyEnable; Server = [string]$k.ProxyServer }
    } catch { return [ordered]@{ Enable = "0"; Server = "" } }
}
$InitProxy = Get-CurrentIEProxy
if ([string]::IsNullOrWhiteSpace($CapturedProxyEnable)) { $CapturedProxyEnable = $InitProxy.Enable }
if ([string]::IsNullOrWhiteSpace($CapturedProxyServer)) { $CapturedProxyServer = $InitProxy.Server }

# Detectar se a maquina pertence a Dominio Active Directory vs Workgroup
$script:IsDomain = $false
$script:DomainName = "WORKGROUP"
try {
    $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
    if ($cs) {
        $script:IsDomain = [bool]$cs.PartOfDomain
        if ($cs.Domain) { $script:DomainName = [string]$cs.Domain }
    }
} catch {}

$script:LastAudit = $null
$script:DetectedPrinters = @()
$script:SearchDriverItems = @()

function Get-CatalogEntries {
    $catFile = Join-Path $PendriveDir "drivers_catalog.json"
    if (Test-Path $catFile) {
        try {
            $j = Get-Content $catFile -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($j -and $j.drivers) { return @($j.drivers) }
        } catch {}
    }
    return @()
}

function Search-MicrosoftUpdateCatalog {
    param([string]$Query, [int]$MaxResults = 12)
    $list = New-Object System.Collections.ArrayList
    if ([string]::IsNullOrWhiteSpace($Query)) { return $list }
    try {
        $qEnc = [Uri]::EscapeDataString($Query.Trim())
        $url = "https://www.catalog.update.microsoft.com/Search.aspx?q=$qEnc"
        $reqP = @{ Uri = $url; UseBasicParsing = $true; TimeoutSec = 10 }
        if ($CapturedProxyEnable -eq "1" -and -not [string]::IsNullOrWhiteSpace($CapturedProxyServer)) {
            $pu = if ($CapturedProxyServer -notmatch "^https?://") { "http://$CapturedProxyServer" } else { $CapturedProxyServer }
            $reqP["Proxy"] = $pu; $reqP["ProxyUseDefaultCredentials"] = $true
        }
        $resp = Invoke-WebRequest @reqP -ErrorAction Stop
        $matches = [regex]::Matches($resp.Content, "id=`"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})_link`"[^>]*>([\s\S]*?)</a>")
        $seen = @{}
        foreach ($m in $matches) {
            $guid = $m.Groups[1].Value
            if ($seen.ContainsKey($guid)) { continue }
            $seen[$guid] = $true
            $title = ([System.Net.WebUtility]::HtmlDecode(($m.Groups[2].Value -replace "<[^>]+>", "")) -replace "\s+", " ").Trim()
            if ($title -match "x86|ARM64|Itanium" -and $title -notmatch "x64|AMD64") { continue }
            [void]$list.Add([PSCustomObject]@{
                Source     = "MS_CATALOG_GUID"
                SourceLbl  = "Web (Microsoft Catalog)"
                DomainSafe = ($title -match "Universal|PCL|Class|V4|64")
                CompatLbl  = $(if ($title -match "Universal|PCL|Class|V4") { "DOMINIO OK (WHQL)" } else { "WHQL (Testar Dominio)" })
                Name       = $title
                Type       = "CAB/WHQL"
                Value      = $guid
                Hint       = $title
            })
            if ($list.Count -ge $MaxResults) { break }
        }
    } catch {}
    return $list
}

function Search-UniversalDrivers {
    param([string]$ModelQuery, [string]$ConnMode, [scriptblock]$OnStatus)
    $results = New-Object System.Collections.ArrayList
    $qClean = if ($ModelQuery) { $ModelQuery.Trim() } else { "" }

    # 1. Pendrive Local (Drivers\Dominio_PCL6_Universal, Padrao_Workgroup, Cache_Web, Drivers\)
    if ($OnStatus) { & $OnStatus "Pesquisando drivers locais no Pendrive..." }
    $drvRoot = Join-Path $PendriveDir "Drivers"
    if (Test-Path $drvRoot) {
        $files = @(Get-ChildItem $drvRoot -Recurse -File -Include *.inf,*.exe,*.cab,*.zip -ErrorAction SilentlyContinue)
        foreach ($f in $files) {
            $rel = $f.FullName.Substring($drvRoot.Length).TrimStart('\')
            $isDomFolder = ($rel -match "Dominio|PCL6|Universal|UPD|V4")
            $isStdFolder = ($rel -match "Padrao_Workgroup|_STD_")
            $domSafe = ($isDomFolder -or -not $isStdFolder)
            $srcType = switch -Regex ($f.Extension.ToLower()) {
                "\.inf$" { "LOCAL_INF" }
                "\.cab$" { "LOCAL_CAB" }
                "\.zip$" { "LOCAL_ZIP" }
                default  { "LOCAL_EXE" }
            }
            $scoreMatch = ([string]::IsNullOrWhiteSpace($qClean) -or ($f.FullName -match ([regex]::Escape(($qClean -split '\s+')[0]))))
            if ($scoreMatch -or $files.Count -le 15) {
                [void]$results.Add([PSCustomObject]@{
                    Source     = $srcType
                    SourceLbl  = "Pendrive (Offline)"
                    DomainSafe = $domSafe
                    CompatLbl  = $(if ($domSafe) { "DOMINIO OK (Offline)" } else { "WORKGROUP / V3 (Pode dar 0x07d1 em Dominio)" })
                    Name       = $rel
                    Type       = $f.Extension.ToUpper().TrimStart('.')
                    Value      = $f.FullName
                    Hint       = ""
                })
            }
        }
    }

    # 2. Catalogo universal editavel (drivers_catalog.json)
    if ($OnStatus) { & $OnStatus "Consultando catalogo universal (drivers_catalog.json)..." }
    $catEntries = Get-CatalogEntries
    foreach ($ce in $catEntries) {
        if ($ce.type -eq "INBOX") { continue }
        $pat = if ($ce.modelPattern) { $ce.modelPattern } else { ".*" }
        if ([string]::IsNullOrWhiteSpace($qClean) -or ($qClean -match $pat) -or ($ce.brand -and $qClean -match [regex]::Escape($ce.brand))) {
            if ($ce.type -eq "CATALOG_QUERY" -and $ce.catalogQuery) {
                $msSub = Search-MicrosoftUpdateCatalog -Query $ce.catalogQuery -MaxResults 4
                foreach ($it in $msSub) { [void]$results.Add($it) }
            } elseif ($ce.url) {
                [void]$results.Add([PSCustomObject]@{
                    Source     = "WEB_URL"
                    SourceLbl  = "Web (Download Direto)"
                    DomainSafe = [bool]$ce.domainSafe
                    CompatLbl  = $(if ($ce.domainSafe) { "RECOMENDADO DOMINIO" } else { "SO WORKGROUP (V3)" })
                    Name       = $ce.name
                    Type       = $ce.type
                    Value      = $ce.url
                    Hint       = [string]$ce.driverNameHint
                })
            }
        }
    }

    # 3. Pesquisa online ao vivo no Microsoft Update Catalog para QUALQUER modelo digitado/detectado
    if (-not [string]::IsNullOrWhiteSpace($qClean)) {
        if ($OnStatus) { & $OnStatus "Pesquisando '$qClean' no Catalogo Oficial da Microsoft (WHQL)..." }
        $msHits = Search-MicrosoftUpdateCatalog -Query $qClean -MaxResults 10
        foreach ($mh in $msHits) { [void]$results.Add($mh) }
    }

    # 4. Drivers Nativos Universais do Windows (sempre disponiveis 100% offline e compativeis com Dominio/WPP!)
    [void]$results.Add([PSCustomObject]@{
        Source     = "INBOX"
        SourceLbl  = "Windows Nativo (Offline)"
        DomainSafe = $true
        CompatLbl  = "DOMINIO OK (100% Compativel)"
        Name       = "Microsoft PCL6 Class Driver (Universal USB / Rede TCP-IP 9100)"
        Type       = "INBOX/V4"
        Value      = "Microsoft PCL6 Class Driver"
        Hint       = "Microsoft PCL6 Class Driver"
    })
    [void]$results.Add([PSCustomObject]@{
        Source     = "INBOX"
        SourceLbl  = "Windows Nativo (Offline)"
        DomainSafe = $true
        CompatLbl  = "DOMINIO + WPP OK (Mopria)"
        Name       = "Microsoft IPP Class Driver (Universal Rede IPP 631 / Moderno)"
        Type       = "INBOX/IPP"
        Value      = "Microsoft IPP Class Driver"
        Hint       = "Microsoft IPP Class Driver"
    })
    [void]$results.Add([PSCustomObject]@{
        Source     = "INBOX"
        SourceLbl  = "Windows Nativo (Offline)"
        DomainSafe = $true
        CompatLbl  = "DOMINIO OK (PostScript)"
        Name       = "Microsoft PS Class Driver (Universal PostScript)"
        Type       = "INBOX/PS"
        Value      = "Microsoft PS Class Driver"
        Hint       = "Microsoft PS Class Driver"
    })

    # Ordena: em Dominio, coloca os DomainSafe no topo!
    if ($script:IsDomain) {
        $ordered = @($results | Sort-Object @{Expression={$_.DomainSafe}; Descending=$true})
        return $ordered
    }
    return @($results)
}

# ==============================================================================
# HELPERS DE REDE E IDENTIFICACAO DE IMPRESSORAS
# ==============================================================================
function Test-TcpMulti {
    param([array]$Targets, [int]$TimeoutMs = 1200)
    $entries = @()
    foreach ($t in $Targets) {
        $tc = $null; $ar = $null
        try {
            $tc = New-Object System.Net.Sockets.TcpClient
            $ar = $tc.BeginConnect($t.Host, $t.Port, $null, $null)
        } catch {}
        $entries += [PSCustomObject]@{ Key = $t.Key; Host = $t.Host; Port = $t.Port; Client = $tc; Async = $ar }
    }
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $TimeoutMs) {
        $pend = 0
        foreach ($e in $entries) { if ($e.Async -and -not $e.Async.IsCompleted) { $pend++ } }
        if ($pend -eq 0) { break }
        [System.Windows.Forms.Application]::DoEvents()
        Start-Sleep -Milliseconds 40
    }
    $map = @{}
    foreach ($e in $entries) {
        $ok = $false
        try {
            if ($e.Async -and $e.Async.IsCompleted -and $e.Client -and $e.Client.Connected) {
                $e.Client.EndConnect($e.Async)
                $ok = $true
            }
        } catch { $ok = $false }
        finally { if ($e.Client) { try { $e.Client.Close() } catch {} } }
        $map[$e.Key] = $ok
    }
    return $map
}

function Resolve-PortIp {
    param($PortObj, $PortName)
    if ($PortObj -and $PortObj.PrinterHostAddress) {
        $addr = [string]$PortObj.PrinterHostAddress
        if ($addr -match "\d+\.\d+\.\d+\.\d+") { return $Matches[0] }
        try {
            $ip = [Net.Dns]::GetHostAddresses($addr) | Where-Object { $_.AddressFamily -eq "InterNetwork" } | Select-Object -First 1
            if ($ip) { return $ip.IPAddressToString }
        } catch {}
        return $addr
    }
    if ($PortName -match "(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})") { return $Matches[1] }
    # Tentar resolver WSD port no registro
    if ($PortName -match "^WSD-") {
        try {
            $wsdKeys = Get-ChildItem "HKLM:\SYSTEM\CurrentControlSet\Enum\SWD\DAFWSDProvider" -ErrorAction SilentlyContinue
            foreach ($k in $wsdKeys) {
                $props = Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue
                $loc = [string]$props.LocationInformation
                if ($loc -match "(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})") { return $Matches[1] }
            }
        } catch {}
    }
    return ""
}

function Get-NetworkPrinterWebTitle {
    param([string]$Ip)
    try {
        $wr = [System.Net.HttpWebRequest]::Create("http://$Ip/")
        $wr.Proxy = $null
        $wr.Timeout = 1500
        $resp = $wr.GetResponse()
        $sr = New-Object IO.StreamReader($resp.GetResponseStream())
        $html = $sr.ReadToEnd()
        $sr.Close(); $resp.Close()
        if ($html -match "<title[^>]*>([^<]{2,100})</title>") {
            return ($Matches[1].Trim() -replace "\s+", " ")
        }
    } catch {}
    return ""
}

function Scan-LanPrinters {
    param([scriptblock]$OnProgress)
    $found = New-Object System.Collections.ArrayList
    # Determinar prefixo /24 da placa Ethernet/Wi-Fi principal
    $localIp = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" -and $_.InterfaceAlias -notmatch "vEthernet|Loopback|WSL|Docker|Radmin" } |
        Select-Object -First 1 -ExpandProperty IPAddress
    if (-not $localIp -or $localIp -notmatch "^(\d+\.\d+\.\d+)\.") { return $found }
    $prefix = $Matches[1]

    # Varre em blocos de 50 IPs na porta 9100 (RAW - padrao universal de impressoras Epson/HP/Brother/Canon)
    for ($start = 1; $start -le 254; $start += 51) {
        $end = [Math]::Min(254, $start + 50)
        if ($OnProgress) { & $OnProgress "Varrendo rede local $prefix.$start..$end (porta 9100 RAW)..." }
        $targets = @()
        for ($i = $start; $i -le $end; $i++) {
            $ip = "$prefix.$i"
            $targets += @{ Key = $ip; Host = $ip; Port = 9100 }
        }
        $res = Test-TcpMulti -Targets $targets -TimeoutMs 650
        foreach ($kv in $res.GetEnumerator()) {
            if ($kv.Value) {
                $ipFound = $kv.Key
                $title = Get-NetworkPrinterWebTitle -Ip $ipFound
                $label = if ($title) { $title } else { "Impressora de Rede (Porta 9100 aberta)" }
                [void]$found.Add([PSCustomObject]@{ IP = $ipFound; Model = $label; Port9100 = $true })
            }
        }
    }
    return $found
}

# ==============================================================================
# MOTOR DE INSPECAO (NIVEL MEDIO E NIVEL COMPLETO)
# ==============================================================================
function Run-PrinterInspection {
    param(
        [ValidateSet("Media", "Completa")]
        [string]$Level = "Media",
        [scriptblock]$OnProgress,
        [scriptblock]$OnCheck,
        [scriptblock]$OnPrinter
    )

    $audit = [ordered]@{
        Level          = $Level
        Timestamp      = (Get-Date).ToString("dd/MM/yyyy HH:mm:ss zzz")
        MachineName    = $env:COMPUTERNAME
        DomainName     = $env:USERDNSDOMAIN
        OSCaption      = ""
        OSBuild        = ""
        Arch           = $env:PROCESSOR_ARCHITECTURE
        MachineIP      = ""
        Gateway        = ""
        Printers       = New-Object System.Collections.ArrayList
        LanPrinters    = New-Object System.Collections.ArrayList
        Checks         = New-Object System.Collections.ArrayList
        Flags          = New-Object System.Collections.ArrayList
        RawLog         = New-Object System.Collections.ArrayList
        SuggestedFixes = [ordered]@{
            FixWPP            = $false
            Fix07d1Reg        = $false
            FixSpooler        = $false
            FixSnmpOffline    = $false
            FixSharedNet      = $false
            PurgeEpsonDrivers = $false
            ConvertWsdToIp    = $false
            InstallTestDriver = $false
            FixSetupFlags     = $false
            WsdPrinterName    = ""
            WsdPrinterIp      = ""
            TestPort          = ""
        }
        VerdictLevel   = "OK"
        VerdictTitle   = ""
        VerdictSummary = ""
        SolutionGuide  = ""
    }

    function Prog($m) {
        if ($OnProgress) { & $OnProgress $m }
        [System.Windows.Forms.Application]::DoEvents()
    }
    function Add-Chk($Status, $Category, $Detail, $HowToFix) {
        $c = [PSCustomObject]@{ Status = $Status; Category = $Category; Detail = $Detail; Fix = $HowToFix }
        [void]$audit.Checks.Add($c)
        [void]$audit.RawLog.Add("[$Status] $Category :: $Detail" + ($(if ($HowToFix) { " | Solucao: $HowToFix" } else { "" })))
        if ($OnCheck) { & $OnCheck $c }
        [System.Windows.Forms.Application]::DoEvents()
    }

    # --- 1. Sistema Operacional e Rede da Maquina ---
    Prog "[$Level] Identificando Windows, arquitetura, IP e rede..."
    try {
        $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
        if ($os) {
            $audit.OSCaption = $os.Caption
            $audit.OSBuild   = "$($os.Version) (Build $($os.BuildNumber))"
        }
    } catch {}
    $ips = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" } |
        Select-Object -ExpandProperty IPAddress)
    $audit.MachineIP = ($ips -join ", ")
    $gw = Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1 -ExpandProperty NextHop
    $audit.Gateway = [string]$gw

    Add-Chk "INFO" "Ambiente do Sistema" ("{0} | {1} | {2} | Host: {3} ({4}) | IP: {5}" -f $audit.OSCaption, $audit.OSBuild, $audit.Arch, $audit.MachineName, ($audit.DomainName -replace '^$','WORKGROUP'), $audit.MachineIP) ""

    # --- 2. Servico Spooler e Fila ---
    Prog "[$Level] Verificando servico Spooler de Impressao e fila..."
    $spool = Get-Service -Name Spooler -ErrorAction SilentlyContinue
    $spoolFiles = @(Get-ChildItem "$env:SystemRoot\System32\spool\PRINTERS" -Force -ErrorAction SilentlyContinue)
    if (-not $spool -or $spool.Status -ne "Running") {
        Add-Chk "ERRO" "Spooler de Impressao" ("Servico Spooler esta $($spool.Status) (StartType: $($spool.StartType)).") "Iniciar/reiniciar o Spooler de Impressao."
        [void]$audit.Flags.Add("SPOOLER_STOPPED")
        $audit.SuggestedFixes.FixSpooler = $true
    } elseif ($spoolFiles.Count -gt 0) {
        Add-Chk "AVISO" "Spooler / Fila Travada" ("Spooler ativo, mas ha $($spoolFiles.Count) arquivo(s) pendente(s)/travado(s) em spool\PRINTERS.") "Parar Spooler, limpar spool\PRINTERS e reiniciar."
        [void]$audit.Flags.Add("QUEUE_STUCK")
        $audit.SuggestedFixes.FixSpooler = $true
    } else {
        Add-Chk "OK" "Spooler de Impressao" "Servico Spooler em execucao e pasta spool\PRINTERS limpa." ""
    }

    # --- 3. Identificacao de TODAS as Impressoras Instaladas (USB, IP, WSD, Compartilhada) ---
    Prog "[$Level] Identificando impressoras instaladas, portas, drivers e IPs..."
    $portsMap = @{}
    Get-PrinterPort -ErrorAction SilentlyContinue | ForEach-Object { $portsMap[$_.Name] = $_ }
    $printers = @(Get-Printer -ErrorAction SilentlyContinue)
    $netTargets = @()
    $epsonCount = 0
    $incompleteCount = 0
    $offlineCount = 0
    $wsdCount = 0

    foreach ($pr in $printers) {
        $pObj = $portsMap[$pr.PortName]
        $ip   = Resolve-PortIp -PortObj $pObj -PortName $pr.PortName
        $connType = "Outro"
        if ($pr.PortName -match "^USB\d+")       { $connType = "USB" }
        elseif ($pr.PortName -match "^WSD-")     { $connType = "Rede (WSD - Instavel)" }
        elseif ($pr.Name -match "^\\\\" -or $pr.PortName -match "^\\\\") { $connType = "Compartilhada (SMB)" }
        elseif ($ip)                             { $connType = "Rede (TCP/IP)" }
        elseif ($pr.PortName -match "PORTPROMPT|FILE:|NUL|XPS|PDF|Fax|OneNote") { $connType = "Virtual / Sistema" }

        $isEpson = ($pr.Name -match "EPSON" -or $pr.DriverName -match "EPSON")
        if ($isEpson) { $epsonCount++ }

        # Checar SNMP na porta TCP/IP
        $snmpOn = $false
        if ($connType -eq "Rede (TCP/IP)") {
            $rp = "HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors\Standard TCP/IP Port\Ports\$($pr.PortName)"
            if (Test-Path $rp) {
                $sv = (Get-ItemProperty $rp -ErrorAction SilentlyContinue)."SNMP Enabled"
                if ($sv -eq 1) { $snmpOn = $true }
            }
        }

        $jobs = @(Get-PrintJob -PrinterName $pr.Name -ErrorAction SilentlyContinue).Count
        $statusTxt = [string]$pr.PrinterStatus
        if ([string]::IsNullOrWhiteSpace($pr.DriverName)) {
            $statusTxt = "INSTALACAO INCOMPLETA (Sem Driver)"
            $incompleteCount++
        }
        # Verificar status no WMI tambem (detecta WorkOffline e DetectedErrorState)
        $wmiP = Get-CimInstance Win32_Printer -Filter ("Name='" + ($pr.Name -replace "'","''") + "'") -ErrorAction SilentlyContinue
        if ($wmiP -and $wmiP.WorkOffline) { $statusTxt = "OFFLINE (WorkOffline=True)"; $offlineCount++ }
        elseif ($statusTxt -match "Offline|Error|NotAvailable|DoorOpen|NoToner|PaperJam") { $offlineCount++ }

        if ($connType -eq "Rede (WSD - Instavel)") {
            $wsdCount++
            if ([string]::IsNullOrWhiteSpace($audit.SuggestedFixes.WsdPrinterName) -or $isEpson) {
                $audit.SuggestedFixes.WsdPrinterName = $pr.Name
                $audit.SuggestedFixes.WsdPrinterIp   = $ip
            }
        }
        if ($connType -eq "USB" -and ([string]::IsNullOrWhiteSpace($audit.SuggestedFixes.TestPort) -or $isEpson)) {
            $audit.SuggestedFixes.TestPort = $pr.PortName
        }

        $pItem = [PSCustomObject]@{
            Name       = $pr.Name
            Driver     = $pr.DriverName
            ConnType   = $connType
            Port       = $pr.PortName
            IP         = $(if ($ip) { $ip } else { "-" })
            Status     = $statusTxt
            Jobs       = $jobs
            SnmpOn     = $snmpOn
            IsEpson    = $isEpson
            NetTest    = "-"
        }
        [void]$audit.Printers.Add($pItem)
        if ($OnPrinter) { & $OnPrinter $pItem }

        if ($ip -and $ip -match "^\d+\.\d+\.\d+\.\d+$") {
            $netTargets += @{ Key = "$ip|9100"; Host = $ip; Port = 9100 }
            $netTargets += @{ Key = "$ip|631";  Host = $ip; Port = 631 }
            $netTargets += @{ Key = "$ip|80";   Host = $ip; Port = 80 }
        }
    }

    # Testar conectividade das impressoras de rede em paralelo
    if ($netTargets.Count -gt 0) {
        Prog "[$Level] Testando portas de rede (9100 RAW / 631 IPP / 80 Web) das impressoras..."
        $netRes = Test-TcpMulti -Targets $netTargets -TimeoutMs 1500
        foreach ($pi in $audit.Printers) {
            if ($pi.IP -match "^\d+\.\d+\.\d+\.\d+$") {
                $r9100 = $netRes["$($pi.IP)|9100"]
                $r631  = $netRes["$($pi.IP)|631"]
                $r80   = $netRes["$($pi.IP)|80"]
                $pi.NetTest = "9100=$r9100 | 631=$r631 | 80=$r80"
                if (-not $r9100 -and -not $r631) {
                    Add-Chk "ERRO" ("Rede Impressora: $($pi.Name)") ("IP $($pi.IP) inacessivel ($($pi.NetTest)).") "Conferir se a impressora esta ligada, na mesma rede/VLAN e se o IP nao mudou."
                    [void]$audit.Flags.Add("NET_PRINTER_UNREACHABLE")
                } else {
                    Add-Chk "OK" ("Rede Impressora: $($pi.Name)") ("IP $($pi.IP) respondendo ($($pi.NetTest)).") ""
                }
            }
            if ($pi.SnmpOn) {
                Add-Chk "AVISO" ("SNMP Ativo: $($pi.Name)") ("Porta $($pi.Port) esta com SNMP Status ativado — causa classica de impressora Epson/HP ficar 'Offline'.") "Marcar 'Desativar SNMP Status' e corrigir."
                [void]$audit.Flags.Add("SNMP_ENABLED")
                $audit.SuggestedFixes.FixSnmpOffline = $true
            }
        }
    }

    if ($wsdCount -gt 0) {
        Add-Chk "AVISO" "Porta WSD Detectada" ("$wsdCount impressora(s) usando porta WSD (instavel no Windows 11, costuma cair Offline ou perder driver).") "Converter porta WSD para Standard TCP/IP Port (IP fixo)."
        [void]$audit.Flags.Add("WSD_PORT_USED")
        $audit.SuggestedFixes.ConvertWsdToIp = $true
    }
    if ($incompleteCount -gt 0) {
        Add-Chk "ERRO" "Impressora com Instalacao Incompleta" ("$incompleteCount impressora(s) sem driver valido vinculado (sintoma classico do 0x000007d1).") "Aplicar correcoes WPP + PostSPUpgrade + Limpeza DriverStore."
        [void]$audit.Flags.Add("INCOMPLETE_INSTALL")
        $audit.SuggestedFixes.FixWPP = $true
        $audit.SuggestedFixes.Fix07d1Reg = $true
    }
    if ($printers.Count -eq 0) {
        Add-Chk "AVISO" "Impressoras Instaladas" "Nenhuma impressora encontrada no Spooler." "Conectar impressora ou usar instalador offline."
    } else {
        Add-Chk "INFO" "Resumo de Impressoras" ("Total: $($printers.Count) | Epson: $epsonCount | Offline/Erro: $offlineCount | WSD: $wsdCount") ""
    }

    # --- 4. Windows Protected Print (WPP) e Windows Ready Print ---
    Prog "[$Level] Verificando Windows Protected Print (WPP) e Windows Ready Print..."
    $wppKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\WPP"
    $wppMode = $null; $wppGpo = $null
    if (Test-Path $wppKey) {
        $pWpp = Get-ItemProperty $wppKey -ErrorAction SilentlyContinue
        $wppMode = $pWpp.WindowsProtectedPrintMode
        $wppGpo  = $pWpp.WindowsProtectedPrintGroupPolicyState
    }
    $legacyDef = (Get-ItemProperty "HKCU:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows" -Name "LegacyDefaultPrinterMode" -ErrorAction SilentlyContinue).LegacyDefaultPrinterMode

    if ($wppMode -eq 1 -or $wppGpo -eq 1) {
        Add-Chk "ERRO" "Windows Protected Print (WPP)" ("ATIVO! (Mode=$wppMode, GPO=$wppGpo) — BLOQUEIA drivers V3 da Epson (Standard e PCL6) gerando erro 0x000007d1!") "Desativar WPP (WindowsProtectedPrintMode=0) e reiniciar Spooler."
        [void]$audit.Flags.Add("WPP_ENABLED")
        $audit.SuggestedFixes.FixWPP = $true
    } else {
        Add-Chk "OK" "Windows Protected Print (WPP)" "WPP nao esta forcado no Registro (Mode=$wppMode)." ""
    }
    if ($legacyDef -ne 1) {
        Add-Chk "AVISO" "Gerenciamento Automatico / Ready Print" "Windows pode alterar impressora padrao / priorizar Ready Print (LegacyDefaultPrinterMode=$legacyDef)." "Desativar em Preferencias de Impressora ou via correcao automatica."
        $audit.SuggestedFixes.FixWPP = $true
    } else {
        Add-Chk "OK" "Gerenciamento de Impressora Padrao" "Gerenciamento automatico pelo Windows desativado (LegacyDefaultPrinterMode=1)." ""
    }

    # --- 5. Erro 0x000007d1: Chave PostSPUpgrade e Print Processor winprint ---
    Prog "[$Level] Verificando chave PostSPUpgrade (0x000007d1) e Print Processor winprint..."
    $hasPostSp = Test-Path "HKLM:\SYSTEM\CurrentControlSet\Control\Print\PostSPUpgrade"
    if ($hasPostSp) {
        Add-Chk "ERRO" "Registro PostSPUpgrade (0x000007d1)" "Chave HKLM\...\Control\Print\PostSPUpgrade ENCONTRADA! Causa direta do erro 0x000007d1 (O driver especificado e invalido)." "Remover chave PostSPUpgrade e reiniciar Spooler."
        [void]$audit.Flags.Add("POSTSPUPGRADE_FOUND")
        $audit.SuggestedFixes.Fix07d1Reg = $true
    } else {
        Add-Chk "OK" "Registro PostSPUpgrade (0x000007d1)" "Chave residual PostSPUpgrade ausente." ""
    }

    $wpKey = "HKLM:\SYSTEM\CurrentControlSet\Control\Print\Environments\Windows x64\Print Processors\winprint"
    $wpDll = "$env:SystemRoot\System32\spool\prtprocs\x64\winprint.dll"
    $wpRegVal = (Get-ItemProperty $wpKey -ErrorAction SilentlyContinue).Driver
    if (-not (Test-Path $wpKey) -or $wpRegVal -ne "winprint.dll" -or -not (Test-Path $wpDll)) {
        Add-Chk "ERRO" "Print Processor (winprint)" ("Integridade comprometida! Reg='$wpRegVal' | DLL existe=$(Test-Path $wpDll). Causa erro 0x000007d1.") "Restaurar chave winprint e rodar SFC /scannow."
        [void]$audit.Flags.Add("WINPRINT_BROKEN")
        $audit.SuggestedFixes.Fix07d1Reg = $true
    } else {
        Add-Chk "OK" "Print Processor (winprint)" "Chave winprint e winprint.dll integros." ""
    }

    # --- 6. Politicas de Impressoras Compartilhadas (0x0000011b / 0x00000709 / 0x00000bcb) ---
    Prog "[$Level] Verificando politicas RPC e PointAndPrint (0x0000011b / 0x00000709 / 0x00000bcb)..."
    $rpcPriv = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Print" -Name "RpcAuthnLevelPrivacyEnabled" -ErrorAction SilentlyContinue).RpcAuthnLevelPrivacyEnabled
    $rpcPipe = (Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\RPC" -Name "RpcUseNamedPipeProtocol" -ErrorAction SilentlyContinue).RpcUseNamedPipeProtocol
    $papRest = (Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint" -Name "RestrictDriverInstallationToAdministrators" -ErrorAction SilentlyContinue).RestrictDriverInstallationToAdministrators
    Add-Chk "INFO" "Politicas de Rede/Compartilhamento" ("RpcAuthnLevelPrivacyEnabled={0} | RpcUseNamedPipeProtocol={1} | RestrictDriverInstallToAdmins={2}" -f $(if($null -eq $rpcPriv){"padrao(1)"}else{$rpcPriv}), $(if($null -eq $rpcPipe){"padrao(0)"}else{$rpcPipe}), $(if($null -eq $papRest){"padrao(1)"}else{$papRest})) "Marque 'Corrigir 0x0000011b/0709/0bcb' apenas se houver erro ao conectar impressora compartilhada."

    # --- 7. Dispositivos USB de Impressora (Get-PnpDevice) ---
    Prog "[$Level] Verificando dispositivos USB de impressora no Gerenciador de Dispositivos..."
    $pnpDevs = @(Get-PnpDevice -ErrorAction SilentlyContinue | Where-Object {
        $_.Class -match "^Printer$|^PrintQueue$|^USB$" -and
        ($_.FriendlyName -match "EPSON|Brother|Canon|HP |Kyocera|Ricoh|Samsung|Lexmark|Suporte de Impressao USB|USB Printing Support|WF-M|WorkForce|EcoTank" -or $_.Class -match "^Printer$|^PrintQueue$")
    })
    $errUsb = @($pnpDevs | Where-Object { $_.Status -eq "Error" -or $_.Status -eq "Degraded" })
    $ghostUsb = @($pnpDevs | Where-Object { $_.Status -eq "Unknown" -and $_.FriendlyName -match "EPSON|WF-M|Printer|Impress" })

    if ($errUsb.Count -gt 0) {
        $names = ($errUsb | ForEach-Object { "$($_.FriendlyName) [$($_.Status)]" }) -join "; "
        Add-Chk "ERRO" "Dispositivos USB / Filas PnP" ("Dispositivo(s) com ERRO no Windows: $names") "Fazer limpeza profunda de driver Epson, desconectar USB e reinstalar driver offline."
        [void]$audit.Flags.Add("PNP_DEVICE_ERROR")
        $audit.SuggestedFixes.PurgeEpsonDrivers = $true
        $audit.SuggestedFixes.InstallTestDriver = $true
    } elseif ($pnpDevs.Count -gt 0) {
        $okNames = ($pnpDevs | Where-Object { $_.Status -eq "OK" } | Select-Object -First 4 | ForEach-Object { $_.FriendlyName }) -join "; "
        Add-Chk "OK" "Dispositivos USB / Filas PnP" ("$($pnpDevs.Count) dispositivo(s) detectado(s). Ativos: $okNames" + $(if($ghostUsb.Count -gt 0){" | Fantasmas/desconectados: $($ghostUsb.Count)"}else{""})) ""
    } else {
        Add-Chk "INFO" "Dispositivos USB / Filas PnP" "Nenhuma impressora USB fisica conectada no momento." ""
    }

    # --- 8. Drivers Instalados (Get-PrinterDriver) ---
    Prog "[$Level] Auditando drivers de impressora registrados..."
    $drvs = @(Get-PrinterDriver -ErrorAction SilentlyContinue)
    $epDrvs = @($drvs | Where-Object { $_.Name -match "EPSON" })
    $hasMsPcl6 = @($drvs | Where-Object { $_.Name -match "Microsoft PCL6 Class Driver|Microsoft IPP Class Driver" }).Count -gt 0
    if ($epDrvs.Count -gt 0) {
        $dInfo = ($epDrvs | ForEach-Object { "$($_.Name) (v$($_.MajorVersion))" }) -join "; "
        Add-Chk "INFO" "Drivers Epson Registrados" ("$($epDrvs.Count) driver(s): $dInfo") ""
    } else {
        Add-Chk "INFO" "Drivers Registrados" ("Total de drivers no Spooler: $($drvs.Count) | Nenhum driver Epson instalado ainda | Driver nativo MS disponivel: $hasMsPcl6") ""
    }

    # --- 9. Logs do PrintService/Admin (ultimos erros) ---
    Prog "[$Level] Consultando Event Viewer (Microsoft-Windows-PrintService/Admin)..."
    try {
        $maxEv = if ($Level -eq "Completa") { 30 } else { 10 }
        $evts = @(Get-WinEvent -LogName "Microsoft-Windows-PrintService/Admin" -MaxEvents $maxEv -ErrorAction Stop |
            Where-Object { $_.LevelDisplayName -match "Erro|Error|Cr" })
        if ($evts.Count -gt 0) {
            $e0 = $evts[0]
            $shortMsg = ($e0.Message -replace "\r?\n", " ")
            if ($shortMsg.Length -gt 160) { $shortMsg = $shortMsg.Substring(0, 160) + "..." }
            Add-Chk "ERRO" "Event Viewer (PrintService)" ("$($evts.Count) erro(s) recente(s). Ultimo ($($e0.TimeCreated.ToString('dd/MM HH:mm')) ID $($e0.Id)): $shortMsg") "Ver detalhes completos na aba Logs."
            [void]$audit.Flags.Add("PRINTSERVICE_ERRORS")
            foreach ($ev in ($evts | Select-Object -First 8)) {
                [void]$audit.RawLog.Add(("  [PrintService ID $($ev.Id) $($ev.TimeCreated.ToString('dd/MM HH:mm:ss'))] " + ($ev.Message -replace "\r?\n"," ")))
            }
        } else {
            Add-Chk "OK" "Event Viewer (PrintService)" "Nenhum erro recente no log Microsoft-Windows-PrintService/Admin." ""
        }
    } catch {
        Add-Chk "INFO" "Event Viewer (PrintService)" "Log PrintService/Admin vazio ou requer permissao de Administrador." ""
    }

    # --- 10. Checagem preventiva de HKLM\SYSTEM\Setup (OOBE/Boot) ---
    Prog "[$Level] Checagem preventiva de flags de instalacao do Windows (Setup/OOBE)..."
    $setupKey = "HKLM:\SYSTEM\Setup"
    $badSetup = @()
    foreach ($sv in @("OOBEInProgress", "SetupPhase", "SetupType", "SystemSetupInProgress")) {
        $val = (Get-ItemProperty $setupKey -Name $sv -ErrorAction SilentlyContinue).$sv
        if ($null -ne $val -and $val -ne 0) { $badSetup += "$sv=$val" }
    }
    if ($badSetup.Count -gt 0) {
        Add-Chk "ERRO" "Integridade Setup/OOBE (Boot)" ("ALERTA CRITICO: Flags presas em HKLM\SYSTEM\Setup ($($badSetup -join ', '))! Reiniciar agora causara 'Nao pode concluir a instalacao do Windows'!") "Marcar 'Corrigir flags Setup/OOBE' ANTES de reiniciar o PC!"
        [void]$audit.Flags.Add("SETUP_FLAGS_DIRTY")
        $audit.SuggestedFixes.FixSetupFlags = $true
    } else {
        Add-Chk "OK" "Integridade Setup/OOBE (Boot)" "Todas as flags de Setup/OOBE estao zeradas (seguro reiniciar)." ""
    }

    # ==========================================================================
    # ETAPAS EXCLUSIVAS DA INSPECAO COMPLETA (AUDITORIA TOTAL)
    # ==========================================================================
    if ($Level -eq "Completa") {
        # A. Auditoria do DriverStore (pnputil /enum-drivers)
        Prog "[Completa] Auditando DriverStore (pnputil /enum-drivers) para pacotes Epson e impressores..."
        $pnpRaw = (pnputil.exe /enum-drivers 2>&1 | Out-String)
        $blocks = $pnpRaw -split "(\r?\n){2,}"
        $epPacks = @()
        $allPrintPacks = 0
        foreach ($blk in $blocks) {
            if ($blk -match "Printer|Impress") { $allPrintPacks++ }
            if ($blk -match "EPSON|Seiko Epson|e1wf" -and $blk -match "(oem\d+\.inf)") {
                $oem = $Matches[1]
                $orig = if ($blk -match "Original Name\s*:\s*(\S+)|Nome Original\s*:\s*(\S+)") { if($Matches[1]){$Matches[1]}else{$Matches[2]} } else { "" }
                $epPacks += "$oem ($orig)"
                [void]$audit.RawLog.Add("  [DriverStore Epson] " + ($blk.Trim() -replace "\r?\n"," | "))
            }
        }
        if ($epPacks.Count -gt 0) {
            Add-Chk "INFO" "Auditoria DriverStore (INF)" ("Total pacotes Impressora: $allPrintPacks | Pacotes Epson: $($epPacks.Count) -> $($epPacks -join ', ')") "Se der 'driver em uso' (ex: e1wf1cge.inf), use Limpeza Profunda de Drivers Epson."
        } else {
            Add-Chk "INFO" "Auditoria DriverStore (INF)" ("Total pacotes Impressora no DriverStore: $allPrintPacks | Nenhum pacote Epson (oem*.inf) instalado.") ""
        }

        # B. Auditoria GPO / Restricoes de Instalacao de Dispositivos e HVCI (Core Isolation)
        Prog "[Completa] Auditando GPO de dominio, restricoes de driver USB e HVCI (Core Isolation)..."
        $devRest = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions"
        if (Test-Path $devRest) {
            $drProps = (Get-ItemProperty $devRest -ErrorAction SilentlyContinue).PSObject.Properties | Where-Object { $_.Name -notmatch "^PS" } | ForEach-Object { "$($_.Name)=$($_.Value)" }
            if ($drProps) {
                Add-Chk "ERRO" "GPO Bloqueando Instalacao de Drivers" ("Politica ativa em DeviceInstall\Restrictions: $($drProps -join '; '). Pode impedir qualquer driver em PC recem-formatado no dominio!") "Revisar GPO do dominio ($($audit.DomainName)) com o TI."
                [void]$audit.Flags.Add("GPO_DEVICE_BLOCK")
            }
        } else {
            Add-Chk "OK" "GPO Restricao de Dispositivos" "Nenhuma politica de bloqueio em DeviceInstall\Restrictions." ""
        }

        $hvci = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity" -Name "Enabled" -ErrorAction SilentlyContinue).Enabled
        if ($hvci -eq 1) {
            Add-Chk "AVISO" "Integridade de Memoria (HVCI)" "HVCI (Isolamento de Nucleo) ATIVO (Enabled=1). Drivers antigos/V3 nao assinados para HVCI podem falhar com 0x000007d1." "Preferir driver v4/PCL6 atualizado ou Microsoft IPP/PCL6 Class Driver."
            [void]$audit.Flags.Add("HVCI_ENABLED")
        } else {
            Add-Chk "OK" "Integridade de Memoria (HVCI)" "HVCI desativado (Enabled=$hvci)." ""
        }

        # C. Proxy WinINET vs WinHTTP (explica falha do Epson Lite Online Installer!)
        Prog "[Completa] Auditando Proxy WinINET vs WinHTTP (instalador online Epson)..."
        $winhttpTxt = (netsh winhttp show proxy 2>&1 | Out-String).Trim()
        $hasIeProxy = ($CapturedProxyEnable -eq "1" -and -not [string]::IsNullOrWhiteSpace($CapturedProxyServer))
        if ($hasIeProxy -and $winhttpTxt -match "Acesso direto|Direct access") {
            Add-Chk "AVISO" "Proxy Corporativo vs WinHTTP" ("Proxy de usuario ativo ($CapturedProxyServer), mas WinHTTP direto — explica falha 'O download falhou' no Epson Installer Online!") "Usar instalador OFFLINE completo na pasta Drivers\ do pendrive."
            [void]$audit.Flags.Add("PROXY_BLOCKS_ONLINE_INSTALLER")
        } else {
            Add-Chk "OK" "Proxy / Conectividade Instalador" ("Proxy WinINET: $(if($hasIeProxy){$CapturedProxyServer}else{'Direto'})") ""
        }

        # D. Auditoria de Espaco em Disco, Arquivos Core do Spooler e Firewall Local
        Prog "[Completa] Verificando espaco em C:\, arquivos do Spooler e Firewall do Windows..."
        $cDrive = Get-PSDrive C -ErrorAction SilentlyContinue
        if ($cDrive) {
            $freeGB = [Math]::Round($cDrive.Free / 1GB, 1)
            if ($freeGB -lt 3) {
                Add-Chk "ERRO" "Espaco em Disco (C:)" ("Apenas $freeGB GB livres em C:\ — Spooler falha ao renderizar trabalhos e instalar drivers!") "Liberar espaco em C:\ imediatamente."
                [void]$audit.Flags.Add("LOW_DISK")
            } else {
                Add-Chk "OK" "Espaco em Disco (C:)" ("$freeGB GB livres em C:\.") ""
            }
        }
        $spoolExe = Test-Path "$env:SystemRoot\System32\spoolsv.exe"
        $drvDir3  = Test-Path "$env:SystemRoot\System32\spool\drivers\x64\3"
        Add-Chk $(if($spoolExe){"OK"}else{"ERRO"}) "Arquivos Core do Spooler" ("spoolsv.exe=$spoolExe | drivers\x64\3=$drvDir3") $(if(-not $spoolExe){"Rodar DISM + SFC /scannow." }else{""})

        $fwProfs = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Name):En=$($_.Enabled)/Out=$($_.DefaultOutboundAction)" })
        if ($fwProfs.Count -gt 0) {
            Add-Chk "INFO" "Windows Defender Firewall" ($fwProfs -join " | ") ""
        }

        # E. Event Viewer Application (crashes de spoolsv.exe ou instaladores Epson)
        Prog "[Completa] Auditando falhas de aplicativo (spoolsv / Epson) no Event Viewer..."
        $appErrs = @(Get-EventLog -LogName Application -EntryType Error -Newest 60 -ErrorAction SilentlyContinue |
            Where-Object { $_.Message -match "spoolsv|EPSON|WFM5899|e1wf|PrintIsolationHost|splwow64" } | Select-Object -First 5)
        if ($appErrs.Count -gt 0) {
            Add-Chk "AVISO" "Crashes Spooler/Epson (Application)" ("$($appErrs.Count) falha(s) encontrada(s). Ultima em $($appErrs[0].TimeGenerated.ToString('dd/MM HH:mm')) [$($appErrs[0].Source)].") "Ver log completo na aba Console/Logs e considerar rodar SFC/DISM."
            foreach ($ae in $appErrs) {
                [void]$audit.RawLog.Add("  [AppError $($ae.TimeGenerated.ToString('dd/MM HH:mm'))] " + ($ae.Message -replace "\r?\n"," "))
            }
        } else {
            Add-Chk "OK" "Crashes Spooler/Epson (Application)" "Nenhum crash recente de spoolsv.exe ou driver Epson." ""
        }

        # F. Varredura de Impressoras na Rede Local (porta 9100 RAW)
        Prog "[Completa] Varrendo rede local em busca de impressoras (porta 9100)..."
        $lanFound = Scan-LanPrinters -OnProgress { param($m) Prog $m }
        foreach ($lf in $lanFound) {
            [void]$audit.LanPrinters.Add($lf)
            [void]$audit.RawLog.Add("  [LAN Impressora] IP=$($lf.IP) | Modelo/Web=$($lf.Model)")
        }
        if ($lanFound.Count -gt 0) {
            $lanStr = ($lanFound | ForEach-Object { "$($_.IP) ($($_.Model))" }) -join " | "
            Add-Chk "INFO" "Impressoras Encontradas na Rede" ("$($lanFound.Count) dispositivo(s) com porta 9100 aberta: $lanStr") "Use este IP para adicionar via Standard TCP/IP Port (evite WSD)."
        } else {
            Add-Chk "INFO" "Impressoras Encontradas na Rede" "Nenhuma impressora adicional encontrada na porta 9100 nesta sub-rede." ""
        }
    }

    # ==========================================================================
    # VEREDITO FINAL + GUIA DE SOLUCAO
    # ==========================================================================
    $errCount  = @($audit.Checks | Where-Object { $_.Status -eq "ERRO" }).Count
    $warnCount = @($audit.Checks | Where-Object { $_.Status -eq "AVISO" }).Count

    $guide = New-Object System.Collections.ArrayList
    if ($errCount -gt 0) {
        $audit.VerdictLevel = "ERROR"
        $audit.VerdictTitle = "$errCount ERRO(S) CRITICO(S) E $warnCount AVISO(S) ENCONTRADO(S) — Pronto para corrigir!"
        $audit.VerdictSummary = "Revise os erros listados acima, confira as caixas de correcao marcadas abaixo e clique em 'CORRIGIR SELECIONADOS' (se pedir login de suporte/UAC, basta liberar)."
    } elseif ($warnCount -gt 0) {
        $audit.VerdictLevel = "WARN"
        $audit.VerdictTitle = "NENHUM ERRO CRITICO, MAS HA $warnCount PONTO(S) DE ATENCAO"
        $audit.VerdictSummary = "Ha configuracoes preventivas recomendadas (como SNMP/WSD/Ready Print) que voce pode corrigir com 1 clique abaixo."
    } else {
        $audit.VerdictLevel = "OK"
        $audit.VerdictTitle = "SISTEMA DE IMPRESSAO INTEGRO — Nenhum bloqueio critico encontrado"
        $audit.VerdictSummary = "Spooler, WPP, registro 0x000007d1, winprint e rede estao saudaveis. Se ainda houver falha no driver Epson, use 'Teste Microsoft PCL6/IPP' ou 'Limpeza Profunda'."
    }

    [void]$guide.Add("=== RESUMO DO DIAGNOSTICO ($Level) EM $($audit.Timestamp) ===")
    [void]$guide.Add("Maquina: $($audit.MachineName) | IP: $($audit.MachineIP) | Windows: $($audit.OSCaption) $($audit.OSBuild)")
    [void]$guide.Add("")
    $errosList = @($audit.Checks | Where-Object { $_.Status -eq "ERRO" -or $_.Status -eq "AVISO" })
    if ($errosList.Count -gt 0) {
        [void]$guide.Add("PROBLEMAS DETECTADOS E COMO RESOLVER:")
        $idx = 1
        foreach ($er in $errosList) {
            [void]$guide.Add("$idx. [$($er.Status)] $($er.Category): $($er.Detail)")
            if ($er.Fix) { [void]$guide.Add("   -> Solucao: $($er.Fix)") }
            $idx++
        }
    } else {
        [void]$guide.Add("Nenhum erro critico ou aviso relevante detectado na inspecao $Level.")
    }

    if ($audit.LanPrinters.Count -gt 0) {
        [void]$guide.Add("")
        [void]$guide.Add("IMPRESSORAS DESCOBERTAS NA REDE LOCAL (PORTA 9100):")
        foreach ($lp in $audit.LanPrinters) {
            [void]$guide.Add("  - IP: $($lp.IP)  |  $($lp.Model)")
        }
    }

    [void]$guide.Add("")
    [void]$guide.Add("ROTEIRO DEFINITIVO PARA EPSON WF-M5899 / ERRO 0x000007d1:")
    [void]$guide.Add("  1. Clique em 'CORRIGIR SELECIONADOS' (desativa WPP/Ready Print, limpa PostSPUpgrade, reinicia Spooler e desativa SNMP).")
    [void]$guide.Add("  2. Se a Epson ja deu 'driver em uso' (e1wf1cge.inf), marque 'Limpeza Profunda Drivers Epson', desconecte o cabo USB e clique em Corrigir.")
    [void]$guide.Add("  3. Teste primeiro com 'Fila Teste Microsoft PCL6/IPP': se imprimir, o Windows esta 100% OK.")
    [void]$guide.Add("  4. Use o instalador OFFLINE completo (pasta Drivers\ do pendrive) — nao use o instalador Lite online atras de proxy.")
    [void]$guide.Add("  5. Para rede, prefira sempre Porta Standard TCP/IP (IP fixo, SNMP desativado) em vez de WSD.")

    $audit.SolutionGuide = ($guide -join "`r`n")
    Prog "Inspecao $Level concluida! ($errCount erro(s), $warnCount aviso(s))"
    $script:LastAudit = $audit
    return $audit
}

# ==============================================================================
# CONSTRUCAO DA INTERFACE GRAFICA WINFORMS
# ==============================================================================
$form = New-Object System.Windows.Forms.Form
$form.Text = "Printer Doctor Universal — Auditoria, Download de Drivers e Instalacao (Pendrive)"
$form.Size = New-Object System.Drawing.Size(1120, 810)
$form.MinimumSize = New-Object System.Drawing.Size(980, 680)
$form.StartPosition = "CenterScreen"
$form.BackColor = [System.Drawing.Color]::FromArgb(245, 247, 250)
$form.Font = New-Object System.Drawing.Font("Segoe UI", 9.2)

# Header
$pnlHead = New-Object System.Windows.Forms.Panel
$pnlHead.Dock = "Top"
$pnlHead.Height = 64
$pnlHead.BackColor = [System.Drawing.Color]::FromArgb(15, 23, 42)
$form.Controls.Add($pnlHead)

$lblH1 = New-Object System.Windows.Forms.Label
$lblH1.Text = "Printer Doctor Universal  |  Todas as Marcas (Epson, HP, Brother, Canon e Rede)"
$lblH1.ForeColor = [System.Drawing.Color]::White
$lblH1.Font = New-Object System.Drawing.Font("Segoe UI Semibold", 13)
$lblH1.Location = New-Object System.Drawing.Point(16, 10)
$lblH1.AutoSize = $true
$pnlHead.Controls.Add($lblH1)

$lblH2 = New-Object System.Windows.Forms.Label
$lblH2.Text = "Maquina: $env:COMPUTERNAME  |  Operador: $TargetUser  |  Pendrive: $PendriveDir"
$lblH2.ForeColor = [System.Drawing.Color]::FromArgb(148, 163, 184)
$lblH2.Font = New-Object System.Drawing.Font("Segoe UI", 8.5)
$lblH2.Location = New-Object System.Drawing.Point(18, 38)
$lblH2.AutoSize = $true
$pnlHead.Controls.Add($lblH2)

$lblDomBadge = New-Object System.Windows.Forms.Label
$lblDomBadge.Text = if ($script:IsDomain) { " DOMINIO: $($script:DomainName) " } else { " WORKGROUP (Local) " }
$lblDomBadge.BackColor = if ($script:IsDomain) { [System.Drawing.Color]::FromArgb(124, 58, 237) } else { [System.Drawing.Color]::FromArgb(71, 85, 105) }
$lblDomBadge.ForeColor = [System.Drawing.Color]::White
$lblDomBadge.Font = New-Object System.Drawing.Font("Segoe UI Semibold", 8.8)
$lblDomBadge.TextAlign = "MiddleCenter"
$lblDomBadge.Size = New-Object System.Drawing.Size(185, 28)
$lblDomBadge.Anchor = "Top, Right"
$lblDomBadge.Location = New-Object System.Drawing.Point(718, 18)
$pnlHead.Controls.Add($lblDomBadge)

$lblBadge = New-Object System.Windows.Forms.Label
$lblBadge.Text = if ($IsAdmin) { " MODO: ADMINISTRADOR " } else { " MODO: USUARIO COMUM " }
$lblBadge.BackColor = if ($IsAdmin) { [System.Drawing.Color]::FromArgb(22, 163, 74) } else { [System.Drawing.Color]::FromArgb(217, 119, 6) }
$lblBadge.ForeColor = [System.Drawing.Color]::White
$lblBadge.Font = New-Object System.Drawing.Font("Segoe UI Semibold", 9)
$lblBadge.TextAlign = "MiddleCenter"
$lblBadge.Size = New-Object System.Drawing.Size(185, 28)
$lblBadge.Anchor = "Top, Right"
$lblBadge.Location = New-Object System.Drawing.Point(910, 18)
$pnlHead.Controls.Add($lblBadge)

# Inspection Mode Bar (2 Niveis: Media vs Completa + Login Suporte)
$pnlBar = New-Object System.Windows.Forms.Panel
$pnlBar.Dock = "Top"
$pnlBar.Height = 48
$pnlBar.BackColor = [System.Drawing.Color]::FromArgb(226, 232, 240)
$form.Controls.Add($pnlBar)
$pnlBar.BringToFront()

function New-Btn($text, $x, $y, $w, $h, $bg, $fg) {
    $b = New-Object System.Windows.Forms.Button
    $b.Text = $text
    $b.Location = New-Object System.Drawing.Point($x, $y)
    $b.Size = New-Object System.Drawing.Size($w, $h)
    $b.FlatStyle = "Flat"
    $b.FlatAppearance.BorderSize = 0
    $b.BackColor = $bg
    $b.ForeColor = $fg
    $b.Font = New-Object System.Drawing.Font("Segoe UI Semibold", 9)
    $b.Cursor = [System.Windows.Forms.Cursors]::Hand
    return $b
}

$btnMedAudit   = New-Btn "Inspecao MEDIA (Rapida)"       14  7 185 34 ([System.Drawing.Color]::FromArgb(37, 99, 235))  ([System.Drawing.Color]::White)
$btnFullAudit  = New-Btn "Inspecao COMPLETA (Tudo)"     208  7 195 34 ([System.Drawing.Color]::FromArgb(124, 58, 237)) ([System.Drawing.Color]::White)
$btnElevate    = New-Btn "Login Suporte (Admin/UAC)"    412  7 195 34 ([System.Drawing.Color]::FromArgb(217, 119, 6))  ([System.Drawing.Color]::White)
$btnDriversUsb = New-Btn "Instalar Driver (Pendrive)"   616  7 185 34 ([System.Drawing.Color]::FromArgb(15, 118, 110)) ([System.Drawing.Color]::White)
$btnSaveRep    = New-Btn "Salvar Relatorio Pendrive"    810  7 185 34 ([System.Drawing.Color]::FromArgb(51, 65, 85))   ([System.Drawing.Color]::White)
$btnSfcDism    = New-Btn "SFC + DISM"                  1004  7  92 34 ([System.Drawing.Color]::FromArgb(100, 116, 139)) ([System.Drawing.Color]::White)

if ($IsAdmin) {
    $btnElevate.Text = "Modo Admin Ativo"
    $btnElevate.Enabled = $false
    $btnElevate.BackColor = [System.Drawing.Color]::FromArgb(22, 163, 74)
}
$pnlBar.Controls.AddRange(@($btnMedAudit, $btnFullAudit, $btnElevate, $btnDriversUsb, $btnSaveRep, $btnSfcDism))

# Verdict Banner
$pnlVerdict = New-Object System.Windows.Forms.Panel
$pnlVerdict.Dock = "Top"
$pnlVerdict.Height = 68
$pnlVerdict.BackColor = [System.Drawing.Color]::FromArgb(219, 234, 254)
$form.Controls.Add($pnlVerdict)
$pnlVerdict.BringToFront()

$lblVTitle = New-Object System.Windows.Forms.Label
$lblVTitle.Text = "Escolha o nivel de inspecao acima (Inspecao Media iniciando automaticamente...)"
$lblVTitle.Font = New-Object System.Drawing.Font("Segoe UI Semibold", 11)
$lblVTitle.ForeColor = [System.Drawing.Color]::FromArgb(30, 64, 175)
$lblVTitle.Location = New-Object System.Drawing.Point(16, 8)
$lblVTitle.Size = New-Object System.Drawing.Size(1070, 22)
$lblVTitle.Anchor = "Top, Left, Right"
$pnlVerdict.Controls.Add($lblVTitle)

$lblVDesc = New-Object System.Windows.Forms.Label
$lblVDesc.Text = "Inspecao MEDIA (~5-10s): detecta impressoras, IPs, Spooler, 0x000007d1, WPP e USB.  |  Inspecao COMPLETA: audita tambem DriverStore, GPO, HVCI, Firewall, Proxy e varre a rede local."
$lblVDesc.Font = New-Object System.Drawing.Font("Segoe UI", 8.8)
$lblVDesc.ForeColor = [System.Drawing.Color]::FromArgb(30, 58, 138)
$lblVDesc.Location = New-Object System.Drawing.Point(16, 33)
$lblVDesc.Size = New-Object System.Drawing.Size(1070, 30)
$lblVDesc.Anchor = "Top, Left, Right"
$pnlVerdict.Controls.Add($lblVDesc)

# Bottom Repair Control Panel (Checkboxes + CORRIGIR button)
$pnlFix = New-Object System.Windows.Forms.Panel
$pnlFix.Dock = "Bottom"
$pnlFix.Height = 128
$pnlFix.BackColor = [System.Drawing.Color]::FromArgb(236, 240, 246)
$form.Controls.Add($pnlFix)

$lblFixHdr = New-Object System.Windows.Forms.Label
$lblFixHdr.Text = "CORRECOES AUTOMATICAS VIA POWERSHELL / CMD (marque o que deseja aplicar e clique em CORRIGIR):"
$lblFixHdr.Font = New-Object System.Drawing.Font("Segoe UI Semibold", 8.8)
$lblFixHdr.ForeColor = [System.Drawing.Color]::FromArgb(30, 41, 59)
$lblFixHdr.Location = New-Object System.Drawing.Point(14, 7)
$lblFixHdr.AutoSize = $true
$pnlFix.Controls.Add($lblFixHdr)

function New-Chk($text, $x, $y, $w, $checked) {
    $c = New-Object System.Windows.Forms.CheckBox
    $c.Text = $text
    $c.Location = New-Object System.Drawing.Point($x, $y)
    $c.Size = New-Object System.Drawing.Size($w, 22)
    $c.Checked = $checked
    $c.Font = New-Object System.Drawing.Font("Segoe UI", 8.5)
    return $c
}

$chkWpp      = New-Chk "Desativar WPP + Ready Print"                     14  28 215 $true
$chk07d1     = New-Chk "Fix 0x000007d1 (PostSPUpgrade + winprint)"      235  28 275 $true
$chkSpooler  = New-Chk "Reset Spooler + Limpar Fila Travada"            515  28 240 $true
$chkSnmp     = New-Chk "Desativar SNMP (Fix Offline TCP/IP)"            760  28 230 $true

$chkShared   = New-Chk "Fix Compartilhada (0x011b / 0x0709 / 0x0bcb)"    14  52 275 $false
$chkPurgeEp  = New-Chk "Limpeza Profunda Drivers Epson (DriverStore)"   295  52 280 $false
$chkWsdToIp  = New-Chk "Converter Porta WSD -> TCP/IP Fixo"             580  52 225 $false
$chkTestDrv  = New-Chk "Criar Fila Teste (Microsoft PCL6/IPP)"          810  52 245 $false

$chkSetupFix = New-Chk "Zerar flags presas Setup/OOBE (se houver)"       14  76 275 $false

$btnRunFix   = New-Btn "CORRIGIR SELECIONADOS (PowerShell/CMD)"         310  80 325 38 ([System.Drawing.Color]::FromArgb(22, 163, 74)) ([System.Drawing.Color]::White)
$btnRunFix.Font = New-Object System.Drawing.Font("Segoe UI Semibold", 10)
$btnDeepAdm  = New-Btn "Auditoria Extra (PrintService + GPO)"           646  80 250 38 ([System.Drawing.Color]::FromArgb(71, 85, 105)) ([System.Drawing.Color]::White)
$btnCopySol  = New-Btn "Copiar Relatorio"                               906  80 185 38 ([System.Drawing.Color]::FromArgb(30, 64, 175)) ([System.Drawing.Color]::White)

$pnlFix.Controls.AddRange(@($chkWpp, $chk07d1, $chkSpooler, $chkSnmp, $chkShared, $chkPurgeEp, $chkWsdToIp, $chkTestDrv, $chkSetupFix, $btnRunFix, $btnDeepAdm, $btnCopySol))

# Status Strip
$statusStrip = New-Object System.Windows.Forms.StatusStrip
$lblStatus = New-Object System.Windows.Forms.ToolStripStatusLabel
$lblStatus.Text = "Pronto."
[void]$statusStrip.Items.Add($lblStatus)
$form.Controls.Add($statusStrip)

# Center Tabs
$tabs = New-Object System.Windows.Forms.TabControl
$tabs.Dock = "Fill"
$form.Controls.Add($tabs)
$tabs.BringToFront()

$tabReport = New-Object System.Windows.Forms.TabPage
$tabReport.Text = "1. Impressoras e Erros Encontrados"
$tabReport.BackColor = [System.Drawing.Color]::White
$tabs.TabPages.Add($tabReport)

$tabGuide = New-Object System.Windows.Forms.TabPage
$tabGuide.Text = "2. Relatorio: Como Resolver"
$tabGuide.BackColor = [System.Drawing.Color]::White
$tabs.TabPages.Add($tabGuide)

$tabConsole = New-Object System.Windows.Forms.TabPage
$tabConsole.Text = "3. Console PowerShell / CMD e Logs"
$tabConsole.BackColor = [System.Drawing.Color]::White
$tabs.TabPages.Add($tabConsole)

$tabInstall = New-Object System.Windows.Forms.TabPage
$tabInstall.Text = "4. Instalar e Deixar Pronta (Todas as Marcas)"
$tabInstall.BackColor = [System.Drawing.Color]::FromArgb(248, 250, 252)
$tabs.TabPages.Add($tabInstall)

# Tab 1: Split top (Printers table) + bottom (Checks/Errors table)
$split1 = New-Object System.Windows.Forms.SplitContainer
$split1.Dock = "Fill"
$split1.Orientation = "Horizontal"
$split1.SplitterDistance = 132
$tabReport.Controls.Add($split1)

$lblPrHdr = New-Object System.Windows.Forms.Label
$lblPrHdr.Text = "  IMPRESSORAS IDENTIFICADAS NESTE COMPUTADOR (Destaque em azul para Epson):"
$lblPrHdr.Dock = "Top"; $lblPrHdr.Height = 22
$lblPrHdr.BackColor = [System.Drawing.Color]::FromArgb(241, 245, 249)
$lblPrHdr.Font = New-Object System.Drawing.Font("Segoe UI Semibold", 8.8)
$lblPrHdr.TextAlign = "MiddleLeft"
$split1.Panel1.Controls.Add($lblPrHdr)

$lvPrinters = New-Object System.Windows.Forms.ListView
$lvPrinters.Dock = "Fill"; $lvPrinters.View = "Details"; $lvPrinters.FullRowSelect = $true; $lvPrinters.GridLines = $true
[void]$lvPrinters.Columns.Add("Impressora", 230)
[void]$lvPrinters.Columns.Add("Driver", 210)
[void]$lvPrinters.Columns.Add("Conexao", 135)
[void]$lvPrinters.Columns.Add("Porta", 115)
[void]$lvPrinters.Columns.Add("IP", 110)
[void]$lvPrinters.Columns.Add("Status", 160)
[void]$lvPrinters.Columns.Add("Rede (9100/631/80)", 135)
$split1.Panel1.Controls.Add($lvPrinters)
$lvPrinters.BringToFront()

$lblErrHdr = New-Object System.Windows.Forms.Label
$lblErrHdr.Text = "  ERROS E VERIFICACOES DO SISTEMA DE IMPRESSAO:"
$lblErrHdr.Dock = "Top"; $lblErrHdr.Height = 22
$lblErrHdr.BackColor = [System.Drawing.Color]::FromArgb(241, 245, 249)
$lblErrHdr.Font = New-Object System.Drawing.Font("Segoe UI Semibold", 8.8)
$lblErrHdr.TextAlign = "MiddleLeft"
$split1.Panel2.Controls.Add($lblErrHdr)

$lvChecks = New-Object System.Windows.Forms.ListView
$lvChecks.Dock = "Fill"; $lvChecks.View = "Details"; $lvChecks.FullRowSelect = $true; $lvChecks.GridLines = $true
[void]$lvChecks.Columns.Add("Status", 72)
[void]$lvChecks.Columns.Add("Item Auditado", 225)
[void]$lvChecks.Columns.Add("Diagnostico Encontrado", 460)
[void]$lvChecks.Columns.Add("Como Resolver", 325)
$split1.Panel2.Controls.Add($lvChecks)
$lvChecks.BringToFront()

# Tab 2: Solution Guide
$txtGuide = New-Object System.Windows.Forms.TextBox
$txtGuide.Dock = "Fill"; $txtGuide.Multiline = $true; $txtGuide.ReadOnly = $true; $txtGuide.ScrollBars = "Vertical"
$txtGuide.Font = New-Object System.Drawing.Font("Consolas", 9.8)
$txtGuide.BackColor = [System.Drawing.Color]::White
$tabGuide.Controls.Add($txtGuide)

# Tab 3: Console PowerShell/CMD Output
$txtConsole = New-Object System.Windows.Forms.TextBox
$txtConsole.Dock = "Fill"; $txtConsole.Multiline = $true; $txtConsole.ReadOnly = $true; $txtConsole.ScrollBars = "Both"; $txtConsole.WordWrap = $false
$txtConsole.BackColor = [System.Drawing.Color]::FromArgb(15, 23, 42)
$txtConsole.ForeColor = [System.Drawing.Color]::FromArgb(226, 232, 240)
$txtConsole.Font = New-Object System.Drawing.Font("Consolas", 9.2)
$tabConsole.Controls.Add($txtConsole)

# ==============================================================================
# ABA 4: INSTALADOR UNIVERSAL (DOMINIO vs WORKGROUP + PESQUISA WEB + USO FINAL)
# ==============================================================================
$pnlDomInfo = New-Object System.Windows.Forms.Panel
$pnlDomInfo.Dock = "Top"
$pnlDomInfo.Height = 42
$pnlDomInfo.BackColor = if ($script:IsDomain) { [System.Drawing.Color]::FromArgb(243, 232, 255) } else { [System.Drawing.Color]::FromArgb(224, 242, 254) }
$tabInstall.Controls.Add($pnlDomInfo)

$lblDomInfo = New-Object System.Windows.Forms.Label
$lblDomInfo.Dock = "Fill"
$lblDomInfo.TextAlign = "MiddleLeft"
$lblDomInfo.Font = New-Object System.Drawing.Font("Segoe UI Semibold", 9)
$lblDomInfo.ForeColor = if ($script:IsDomain) { [System.Drawing.Color]::FromArgb(107, 33, 168) } else { [System.Drawing.Color]::FromArgb(7, 89, 133) }
$lblDomInfo.Text = if ($script:IsDomain) {
    "   MAQUINA EM DOMINIO ($($script:DomainName)): Drivers PCL6 / Universal / Class Driver (V4) serao priorizados automaticamente para evitar erro 0x000007d1 / bloqueio GPO!"
} else {
    "   MAQUINA FORA DE DOMINIO (WORKGROUP): Drivers completos da fabricante ou universais liberados (com fallback automatico se houver bloqueio do Windows 11)."
}
$pnlDomInfo.Controls.Add($lblDomInfo)

# Config da impressora alvo (topo)
$pnlPrTarget = New-Object System.Windows.Forms.Panel
$pnlPrTarget.Dock = "Top"
$pnlPrTarget.Height = 112
$pnlPrTarget.BackColor = [System.Drawing.Color]::White
$tabInstall.Controls.Add($pnlPrTarget)
$pnlPrTarget.BringToFront()

$lblT1 = New-Object System.Windows.Forms.Label; $lblT1.Text = "Impressora Detectada (USB / Rede):"; $lblT1.Location = New-Object System.Drawing.Point(12, 10); $lblT1.AutoSize = $true; $lblT1.Font = New-Object System.Drawing.Font("Segoe UI Semibold", 8.5)
$cmbDetected = New-Object System.Windows.Forms.ComboBox; $cmbDetected.Location = New-Object System.Drawing.Point(12, 28); $cmbDetected.Size = New-Object System.Drawing.Size(400, 24); $cmbDetected.DropDownStyle = "DropDownList"
$btnRefreshTargets = New-Btn "Detectar USB / Rede" 420 26 145 27 ([System.Drawing.Color]::FromArgb(51, 65, 85)) ([System.Drawing.Color]::White)

$lblT2 = New-Object System.Windows.Forms.Label; $lblT2.Text = "Marca / Modelo p/ Buscar Driver (qualquer marca):"; $lblT2.Location = New-Object System.Drawing.Point(578, 10); $lblT2.AutoSize = $true; $lblT2.Font = New-Object System.Drawing.Font("Segoe UI Semibold", 8.5)
$txtModelSearch = New-Object System.Windows.Forms.TextBox; $txtModelSearch.Location = New-Object System.Drawing.Point(578, 28); $txtModelSearch.Size = New-Object System.Drawing.Size(270, 24); $txtModelSearch.Text = ""
$btnWebSearch = New-Btn "Pesquisar Web + Pendrive" 856 26 225 27 ([System.Drawing.Color]::FromArgb(37, 99, 235)) ([System.Drawing.Color]::White)

$lblT3 = New-Object System.Windows.Forms.Label; $lblT3.Text = "Nome Final da Impressora:"; $lblT3.Location = New-Object System.Drawing.Point(12, 60); $lblT3.AutoSize = $true; $lblT3.Font = New-Object System.Drawing.Font("Segoe UI Semibold", 8.5)
$txtFinalName = New-Object System.Windows.Forms.TextBox; $txtFinalName.Location = New-Object System.Drawing.Point(12, 78); $txtFinalName.Size = New-Object System.Drawing.Size(280, 24); $txtFinalName.Text = "Impressora Principal"

$lblT4 = New-Object System.Windows.Forms.Label; $lblT4.Text = "Conexao:"; $lblT4.Location = New-Object System.Drawing.Point(304, 60); $lblT4.AutoSize = $true; $lblT4.Font = New-Object System.Drawing.Font("Segoe UI Semibold", 8.5)
$cmbConnMode = New-Object System.Windows.Forms.ComboBox; $cmbConnMode.Location = New-Object System.Drawing.Point(304, 78); $cmbConnMode.Size = New-Object System.Drawing.Size(160, 24); $cmbConnMode.DropDownStyle = "DropDownList"
[void]$cmbConnMode.Items.AddRange(@("USB", "Rede TCP/IP (9100)", "Rede IPP (631)"))
$cmbConnMode.SelectedIndex = 0

$lblT5 = New-Object System.Windows.Forms.Label; $lblT5.Text = "Porta USB ou IP da Impressora:"; $lblT5.Location = New-Object System.Drawing.Point(476, 60); $lblT5.AutoSize = $true; $lblT5.Font = New-Object System.Drawing.Font("Segoe UI Semibold", 8.5)
$txtPortOrIp = New-Object System.Windows.Forms.TextBox; $txtPortOrIp.Location = New-Object System.Drawing.Point(476, 78); $txtPortOrIp.Size = New-Object System.Drawing.Size(210, 24); $txtPortOrIp.Text = "USB001"

$btnOpenVendor = New-Btn "Site Oficial da Marca" 700 76 175 27 ([System.Drawing.Color]::FromArgb(100, 116, 139)) ([System.Drawing.Color]::White)
$btnCacheOnly  = New-Btn "Baixar p/ Pendrive"    884 76 197 27 ([System.Drawing.Color]::FromArgb(15, 118, 110)) ([System.Drawing.Color]::White)

$pnlPrTarget.Controls.AddRange(@($lblT1, $cmbDetected, $btnRefreshTargets, $lblT2, $txtModelSearch, $btnWebSearch, $lblT3, $txtFinalName, $lblT4, $cmbConnMode, $lblT5, $txtPortOrIp, $btnOpenVendor, $btnCacheOnly))

# Rodape da Aba 4 (Opcoes de finalizacao + Botao gigante INSTALAR E DEIXAR PRONTA)
$pnlProvFoot = New-Object System.Windows.Forms.Panel
$pnlProvFoot.Dock = "Bottom"
$pnlProvFoot.Height = 86
$pnlProvFoot.BackColor = [System.Drawing.Color]::FromArgb(241, 245, 249)
$tabInstall.Controls.Add($pnlProvFoot)

$chkProvPreFix  = New-Chk "Pre-corrigir WPP + 0x000007d1 + Spooler"        12 8  265 $true
$chkProvClean   = New-Chk "Remover fila quebrada/antiga antes"            285 8  235 $true
$chkProvA4Def   = New-Chk "Configurar A4 + Online + Impressora Padrao"    528 8  280 $true
$chkProvTestPg  = New-Chk "Enviar Pagina de Teste ao final"               816 8  230 $true
$chkProvFallbck = New-Chk "Fallback auto p/ Microsoft PCL6/IPP se Dominio bloquear (Recomendado)" 12 34 490 $true

$btnProvision   = New-Btn "INSTALAR E DEIXAR PRONTA PARA USO FINAL (PowerShell/UAC)" 520 38 560 40 ([System.Drawing.Color]::FromArgb(22, 163, 74)) ([System.Drawing.Color]::White)
$btnProvision.Font = New-Object System.Drawing.Font("Segoe UI Semibold", 10)
$pnlProvFoot.Controls.AddRange(@($chkProvPreFix, $chkProvClean, $chkProvA4Def, $chkProvTestPg, $chkProvFallbck, $btnProvision))

# Tabela central de drivers encontrados (Pendrive + Web + Microsoft Catalog + Windows Nativo)
$lvDrivers = New-Object System.Windows.Forms.ListView
$lvDrivers.Dock = "Fill"; $lvDrivers.View = "Details"; $lvDrivers.FullRowSelect = $true; $lvDrivers.GridLines = $true
[void]$lvDrivers.Columns.Add("Fonte", 165)
[void]$lvDrivers.Columns.Add("Compatibilidade Dominio", 210)
[void]$lvDrivers.Columns.Add("Driver / Pacote Encontrado", 440)
[void]$lvDrivers.Columns.Add("Tipo", 80)
[void]$lvDrivers.Columns.Add("Origem / Arquivo / GUID", 185)
$tabInstall.Controls.Add($lvDrivers)
$lvDrivers.BringToFront()

# ==============================================================================
# HELPERS DE UI E ESPERA POR LOGIN DE SUPORTE (UAC)
# ==============================================================================
function Set-Verdict($level, $title, $desc) {
    $lblVTitle.Text = $title
    $lblVDesc.Text  = $desc
    switch ($level) {
        "OK"    { $pnlVerdict.BackColor = [System.Drawing.Color]::FromArgb(220,252,231); $lblVTitle.ForeColor = [System.Drawing.Color]::FromArgb(22,101,52);  $lblVDesc.ForeColor = [System.Drawing.Color]::FromArgb(21,128,61) }
        "WARN"  { $pnlVerdict.BackColor = [System.Drawing.Color]::FromArgb(254,243,199); $lblVTitle.ForeColor = [System.Drawing.Color]::FromArgb(146,64,14);  $lblVDesc.ForeColor = [System.Drawing.Color]::FromArgb(180,83,9) }
        "ERROR" { $pnlVerdict.BackColor = [System.Drawing.Color]::FromArgb(254,226,226); $lblVTitle.ForeColor = [System.Drawing.Color]::FromArgb(153,27,27);  $lblVDesc.ForeColor = [System.Drawing.Color]::FromArgb(185,28,28) }
        default { $pnlVerdict.BackColor = [System.Drawing.Color]::FromArgb(219,234,254); $lblVTitle.ForeColor = [System.Drawing.Color]::FromArgb(30,64,175);  $lblVDesc.ForeColor = [System.Drawing.Color]::FromArgb(30,58,138) }
    }
    $pnlVerdict.Refresh()
    [System.Windows.Forms.Application]::DoEvents()
}

function Invoke-ElevatedTaskWithWait {
    param([string]$TaskName, [hashtable]$TaskParams, [string]$FriendlyLabel)

    $id = [Guid]::NewGuid().ToString("N")
    $paramFile  = Join-Path $env:TEMP "epsdoc_in_$id.json"
    $resultFile = Join-Path $env:TEMP "epsdoc_out_$id.json"
    if ($TaskParams) {
        $TaskParams | ConvertTo-Json -Depth 5 | Set-Content -Path $paramFile -Encoding UTF8
    }

    $argStr = "-NoProfile -ExecutionPolicy Bypass -File `"$ScriptPath`" -PendriveDir `"$PendriveDir`" -ElevatedTask `"$TaskName`" -TaskParamsFile `"$paramFile`" -ResultFile `"$resultFile`""

    $prevT = $lblVTitle.Text; $prevD = $lblVDesc.Text
    $prevL = if ($script:LastAudit) { $script:LastAudit.VerdictLevel } else { "INFO" }

    if ($IsAdmin) {
        Set-Verdict "INFO" "Executando '$FriendlyLabel' via PowerShell/CMD (Administrador)..." "Aguarde a conclusao dos comandos..."
        $p = Start-Process -FilePath "powershell.exe" -ArgumentList $argStr -WindowStyle Hidden -PassThru
    } else {
        Set-Verdict "INFO" "AGUARDANDO LOGIN DE SUPORTE / PERMISSAO DE ADMINISTRADOR (UAC)..." "Faca login na janela do Windows (UAC). Assim que voce liberar, o programa continua automaticamente!"
        $lblStatus.Text = "Aguardando voce liberar permissao UAC..."
        [System.Windows.Forms.Application]::DoEvents()
        try {
            $p = Start-Process -FilePath "powershell.exe" -ArgumentList $argStr -Verb RunAs -WindowStyle Hidden -PassThru
        } catch {
            Set-Verdict $prevL $prevT $prevD
            $lblStatus.Text = "Permissao de Administrador cancelada."
            Remove-Item $paramFile -Force -ErrorAction SilentlyContinue
            [System.Windows.Forms.MessageBox]::Show("A solicitacao de Login de Suporte (UAC) foi cancelada.`r`nVoce pode clicar novamente quando quiser liberar.", "Permissao Cancelada", "OK", "Information") | Out-Null
            return $null
        }
        Set-Verdict "INFO" "PERMISSAO LIBERADA! Executando '$FriendlyLabel'..." "Aguarde enquanto os comandos PowerShell/CMD terminam..."
    }

    while (-not $p.HasExited) {
        [System.Windows.Forms.Application]::DoEvents()
        Start-Sleep -Milliseconds 130
    }

    Set-Verdict $prevL $prevT $prevD
    Remove-Item $paramFile -Force -ErrorAction SilentlyContinue

    if (Test-Path $resultFile) {
        try {
            $data = Get-Content $resultFile -Raw -Encoding UTF8 | ConvertFrom-Json
            Remove-Item $resultFile -Force -ErrorAction SilentlyContinue
            return $data
        } catch { return $null }
    }
    return $null
}

function Run-AuditUI([string]$Mode) {
    $btnMedAudit.Enabled = $false; $btnFullAudit.Enabled = $false; $btnRunFix.Enabled = $false
    $lvPrinters.Items.Clear(); $lvChecks.Items.Clear()
    Set-Verdict "INFO" "Executando Inspecao $Mode..." $(if ($Mode -eq "Completa") { "Auditoria total em andamento (DriverStore, GPO, HVCI, Firewall, Event Viewer e varredura da rede local)..." } else { "Inspecao rapida em andamento (Impressoras, IPs, Spooler, WPP, 0x000007d1 e USB)..." })

    $aud = Run-PrinterInspection -Level $Mode -OnProgress {
        param($m)
        $lblStatus.Text = $m
        $statusStrip.Refresh()
    } -OnPrinter {
        param($pi)
        $item = New-Object System.Windows.Forms.ListViewItem($pi.Name)
        [void]$item.SubItems.Add($pi.Driver)
        [void]$item.SubItems.Add($pi.ConnType)
        [void]$item.SubItems.Add($pi.Port)
        [void]$item.SubItems.Add($pi.IP)
        [void]$item.SubItems.Add($pi.Status)
        [void]$item.SubItems.Add($pi.NetTest)
        if ($pi.Status -match "INCOMPLETA|OFFLINE|Error") {
            $item.BackColor = [System.Drawing.Color]::FromArgb(254, 242, 242)
            $item.ForeColor = [System.Drawing.Color]::FromArgb(153, 27, 27)
        } elseif ($pi.IsEpson) {
            $item.BackColor = [System.Drawing.Color]::FromArgb(239, 246, 255)
            $item.ForeColor = [System.Drawing.Color]::FromArgb(30, 64, 175)
        }
        [void]$lvPrinters.Items.Add($item)
        $lvPrinters.Refresh()
    } -OnCheck {
        param($chk)
        $lvi = New-Object System.Windows.Forms.ListViewItem($chk.Status)
        [void]$lvi.SubItems.Add($chk.Category)
        [void]$lvi.SubItems.Add($chk.Detail)
        [void]$lvi.SubItems.Add($chk.Fix)
        switch ($chk.Status) {
            "OK"    { $lvi.BackColor = [System.Drawing.Color]::FromArgb(240,253,244); $lvi.ForeColor = [System.Drawing.Color]::FromArgb(22,101,52) }
            "ERRO"  { $lvi.BackColor = [System.Drawing.Color]::FromArgb(254,242,242); $lvi.ForeColor = [System.Drawing.Color]::FromArgb(153,27,27) }
            "AVISO" { $lvi.BackColor = [System.Drawing.Color]::FromArgb(255,251,235); $lvi.ForeColor = [System.Drawing.Color]::FromArgb(146,64,14) }
            default { $lvi.BackColor = [System.Drawing.Color]::White; $lvi.ForeColor = [System.Drawing.Color]::FromArgb(51,65,85) }
        }
        [void]$lvChecks.Items.Add($lvi)
        $lvChecks.Refresh()
    }

    # Reordena a lista de verificacoes por prioridade (ERRO -> AVISO -> OK -> INFO) para destacar problemas no topo!
    $prio = @{ "ERRO" = 0; "AVISO" = 1; "OK" = 2; "INFO" = 3 }
    $sortedChecks = @($aud.Checks | Sort-Object { if ($prio.ContainsKey($_.Status)) { $prio[$_.Status] } else { 9 } })
    $lvChecks.BeginUpdate()
    $lvChecks.Items.Clear()
    foreach ($chk in $sortedChecks) {
        $lvi = New-Object System.Windows.Forms.ListViewItem($chk.Status)
        [void]$lvi.SubItems.Add($chk.Category)
        [void]$lvi.SubItems.Add($chk.Detail)
        [void]$lvi.SubItems.Add($chk.Fix)
        switch ($chk.Status) {
            "OK"    { $lvi.BackColor = [System.Drawing.Color]::FromArgb(240,253,244); $lvi.ForeColor = [System.Drawing.Color]::FromArgb(22,101,52) }
            "ERRO"  { $lvi.BackColor = [System.Drawing.Color]::FromArgb(254,242,242); $lvi.ForeColor = [System.Drawing.Color]::FromArgb(153,27,27) }
            "AVISO" { $lvi.BackColor = [System.Drawing.Color]::FromArgb(255,251,235); $lvi.ForeColor = [System.Drawing.Color]::FromArgb(146,64,14) }
            default { $lvi.BackColor = [System.Drawing.Color]::White; $lvi.ForeColor = [System.Drawing.Color]::FromArgb(51,65,85) }
        }
        [void]$lvChecks.Items.Add($lvi)
    }
    $lvChecks.EndUpdate()

    # Atualiza coluna Rede (9100/631/80) depois dos testes paralelos
    for ($i = 0; $i -lt $aud.Printers.Count -and $i -lt $lvPrinters.Items.Count; $i++) {
        $lvPrinters.Items[$i].SubItems[6].Text = $aud.Printers[$i].NetTest
    }

    # Pre-marcar checkboxes conforme problemas detectados
    $chkWpp.Checked      = ($aud.SuggestedFixes.FixWPP -or $aud.Flags.Contains("INCOMPLETE_INSTALL"))
    $chk07d1.Checked     = ($aud.SuggestedFixes.Fix07d1Reg -or $aud.Flags.Contains("INCOMPLETE_INSTALL"))
    $chkSpooler.Checked  = ($aud.SuggestedFixes.FixSpooler -or $aud.Flags.Contains("PRINTSERVICE_ERRORS"))
    $chkSnmp.Checked     = $aud.SuggestedFixes.FixSnmpOffline
    $chkWsdToIp.Checked  = ($aud.SuggestedFixes.ConvertWsdToIp -and -not [string]::IsNullOrWhiteSpace($aud.SuggestedFixes.WsdPrinterIp))
    $chkSetupFix.Checked = $aud.SuggestedFixes.FixSetupFlags
    # Opcoes mais invasivas permanecem desmarcadas por seguranca ate o tecnico marcar (exceto alerta visual)
    $chkPurgeEp.Checked  = $false
    $chkShared.Checked   = $false
    $chkTestDrv.Checked  = $false

    Set-Verdict $aud.VerdictLevel $aud.VerdictTitle $aud.VerdictSummary
    $txtGuide.Text = $aud.SolutionGuide
    $txtConsole.Text = "=== AUDITORIA ($Mode) - $($aud.Timestamp) ===`r`n" + ($aud.RawLog -join "`r`n")
    $lblStatus.Text = "Inspecao $Mode concluida em $($aud.Timestamp) | Impressoras: $($aud.Printers.Count) | IP: $($aud.MachineIP)"

    # Popula automaticamente a Aba 4 (Instalar e Deixar Pronta) com as impressoras/portas/IPs detectados!
    Populate-ProvisionTargets $aud

    $btnMedAudit.Enabled = $true; $btnFullAudit.Enabled = $true; $btnRunFix.Enabled = $true
}

function Populate-ProvisionTargets($aud) {
    $cmbDetected.Items.Clear()
    $script:TargetChoices = New-Object System.Collections.ArrayList

    # 1. Impressoras instaladas (priorizando fisicas / USB / Rede)
    if ($aud -and $aud.Printers) {
        foreach ($pr in $aud.Printers) {
            if ($pr.ConnType -eq "Virtual / Sistema") { continue }
            $cm = if ($pr.ConnType -match "USB") { "USB" } elseif ($pr.IP -match "^\d+\.") { "TCPIP" } else { "USB" }
            $pt = if ($cm -eq "TCPIP") { $pr.IP } else { $pr.Port }
            $lbl = "[Instalada/$cm] $($pr.Name) ($pt)"
            [void]$script:TargetChoices.Add([PSCustomObject]@{ Label = $lbl; Model = $pr.Name; FinalName = $pr.Name; ConnMode = $cm; PortOrIp = $pt })
            [void]$cmbDetected.Items.Add($lbl)
        }
    }
    # 2. Portas USB fisicas disponiveis
    $usbPorts = @(Get-PrinterPort -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "^USB00" })
    foreach ($up in $usbPorts) {
        $lbl = "[Porta USB] $($up.Name) ($($up.Description))"
        $mGuess = if ($up.Description -and $up.Description -notmatch "Virtual Printer Port") { $up.Description } else { "Impressora USB" }
        [void]$script:TargetChoices.Add([PSCustomObject]@{ Label = $lbl; Model = $mGuess; FinalName = $mGuess; ConnMode = "USB"; PortOrIp = $up.Name })
        [void]$cmbDetected.Items.Add($lbl)
    }
    # 3. Impressoras descobertas na rede (Inspecao Completa)
    if ($aud -and $aud.LanPrinters) {
        foreach ($lp in $aud.LanPrinters) {
            $lbl = "[Rede LAN] $($lp.Model) (IP: $($lp.IP))"
            [void]$script:TargetChoices.Add([PSCustomObject]@{ Label = $lbl; Model = $lp.Model; FinalName = $lp.Model; ConnMode = "TCPIP"; PortOrIp = $lp.IP })
            [void]$cmbDetected.Items.Add($lbl)
        }
    }
    if ($cmbDetected.Items.Count -eq 0) {
        [void]$cmbDetected.Items.Add("(Manual — digite modelo e Porta USB ou IP abaixo)")
    }
    $cmbDetected.SelectedIndex = 0
}

function Populate-DriverSearchList([string]$query) {
    $lvDrivers.Items.Clear()
    $connStr = if ($cmbConnMode.SelectedIndex -eq 2) { "IPP" } elseif ($cmbConnMode.SelectedIndex -eq 1) { "TCPIP" } else { "USB" }
    $items = Search-UniversalDrivers -ModelQuery $query -ConnMode $connStr -OnStatus {
        param($m)
        $lblStatus.Text = $m
        $statusStrip.Refresh()
        [System.Windows.Forms.Application]::DoEvents()
    }
    $script:SearchDriverItems = @($items)
    foreach ($it in $script:SearchDriverItems) {
        $lvi = New-Object System.Windows.Forms.ListViewItem($it.SourceLbl)
        [void]$lvi.SubItems.Add($it.CompatLbl)
        [void]$lvi.SubItems.Add($it.Name)
        [void]$lvi.SubItems.Add($it.Type)
        [void]$lvi.SubItems.Add($it.Value)
        if ($script:IsDomain -and -not $it.DomainSafe) {
            $lvi.BackColor = [System.Drawing.Color]::FromArgb(254, 242, 242)
            $lvi.ForeColor = [System.Drawing.Color]::FromArgb(153, 27, 27)
        } elseif ($it.DomainSafe) {
            $lvi.BackColor = [System.Drawing.Color]::FromArgb(240, 253, 244)
            $lvi.ForeColor = [System.Drawing.Color]::FromArgb(22, 101, 52)
        }
        [void]$lvDrivers.Items.Add($lvi)
    }
    if ($lvDrivers.Items.Count -gt 0) { $lvDrivers.Items[0].Selected = $true }
    $lblStatus.Text = "Encontrados $($script:SearchDriverItems.Count) driver(s) para '$query'."
}

# ==============================================================================
# EVENTOS DOS BOTOES
# ==============================================================================
$btnMedAudit.Add_Click({ Run-AuditUI "Media" })
$btnFullAudit.Add_Click({ Run-AuditUI "Completa" })

$btnElevate.Add_Click({
    $prevT = $lblVTitle.Text; $prevD = $lblVDesc.Text
    $prevL = if ($script:LastAudit) { $script:LastAudit.VerdictLevel } else { "INFO" }
    Set-Verdict "INFO" "AGUARDANDO LOGIN DE SUPORTE / ADMINISTRADOR (UAC)..." "Faca login na janela do Windows para reabrir o Epson Doctor como Administrador."
    $args = "-NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File `"$ScriptPath`" -PendriveDir `"$PendriveDir`" -TargetUser `"$TargetUser`" -TargetProfile `"$TargetProfile`" -CapturedProxyEnable `"$CapturedProxyEnable`" -CapturedProxyServer `"$CapturedProxyServer`" -AutoMode `"Media`""
    try {
        $ep = Start-Process -FilePath "powershell.exe" -ArgumentList $args -Verb RunAs -PassThru
        if ($ep) {
            Start-Sleep -Milliseconds 1200
            $form.Close()
        }
    } catch {
        Set-Verdict $prevL $prevT $prevD
        [System.Windows.Forms.MessageBox]::Show("Login de suporte (UAC) cancelado. Continuando em modo Usuario Comum.", "UAC Cancelado", "OK", "Information") | Out-Null
    }
})

$btnRunFix.Add_Click({
    $selected = @()
    if ($chkWpp.Checked)      { $selected += "- Desativar Windows Protected Print (WPP) + Ready Print" }
    if ($chk07d1.Checked)     { $selected += "- Remover PostSPUpgrade (0x000007d1) + validar winprint" }
    if ($chkSpooler.Checked)  { $selected += "- Reiniciar Spooler + limpar fila spool\PRINTERS + dependencias" }
    if ($chkSnmp.Checked)     { $selected += "- Desativar SNMP Status em portas TCP/IP (Fix Offline)" }
    if ($chkShared.Checked)   { $selected += "- Aplicar correcoes de rede compartilhada (0x0000011b / 0x00000709 / 0x00000bcb)" }
    if ($chkPurgeEp.Checked)  { $selected += "- LIMPEZA PROFUNDA: remover filas e pacotes Epson do DriverStore (pnputil /force)" }
    if ($chkWsdToIp.Checked)  { $selected += "- Converter porta WSD para Standard TCP/IP Port" }
    if ($chkTestDrv.Checked)  { $selected += "- Criar fila de teste com driver nativo Microsoft PCL6/IPP" }
    if ($chkSetupFix.Checked) { $selected += "- Zerar flags presas em HKLM\SYSTEM\Setup" }

    if ($selected.Count -eq 0) {
        [System.Windows.Forms.MessageBox]::Show("Marque pelo menos uma opcao de correcao antes de clicar em CORRIGIR.", "Nenhuma Opcao Marcada", "OK", "Warning") | Out-Null
        return
    }

    $wsdName = if ($script:LastAudit) { $script:LastAudit.SuggestedFixes.WsdPrinterName } else { "" }
    $wsdIp   = if ($script:LastAudit) { $script:LastAudit.SuggestedFixes.WsdPrinterIp } else { "" }
    $tstPort = if ($script:LastAudit) { $script:LastAudit.SuggestedFixes.TestPort } else { "" }

    if ($chkWsdToIp.Checked -and [string]::IsNullOrWhiteSpace($wsdIp)) {
        [System.Windows.Forms.MessageBox]::Show("Nenhuma impressora em porta WSD com IP resolvido foi detectada automaticamente. Rode a 'Inspecao COMPLETA' para descobrir o IP na rede.", "IP WSD nao encontrado", "OK", "Warning") | Out-Null
        $chkWsdToIp.Checked = $false
    }

    $confirmMsg = "Sera feito backup automatico do Registro (.reg) no pendrive e executadas as seguintes correcoes via PowerShell/CMD:`r`n`r`n" + ($selected -join "`r`n") + "`r`n`r`nSe o Windows pedir Login de Suporte (UAC), basta liberar. Deseja continuar?"
    $ans = [System.Windows.Forms.MessageBox]::Show($confirmMsg, "Confirmar Correcoes", [System.Windows.Forms.MessageBoxButtons]::YesNo, [System.Windows.Forms.MessageBoxIcon]::Question)
    if ($ans -ne [System.Windows.Forms.DialogResult]::Yes) { return }

    $params = @{
        FixWPP            = $chkWpp.Checked
        Fix07d1Reg        = $chk07d1.Checked
        FixSpooler        = $chkSpooler.Checked
        FixSnmpOffline    = $chkSnmp.Checked
        FixSharedNet      = $chkShared.Checked
        PurgeEpsonDrivers = $chkPurgeEp.Checked
        ConvertWsdToIp    = $chkWsdToIp.Checked
        TargetPrinterName = $wsdName
        TargetPrinterIp   = $wsdIp
        InstallTestDriver = $chkTestDrv.Checked
        TestPort          = $tstPort
        FixSetupFlags     = $chkSetupFix.Checked
    }

    $res = Invoke-ElevatedTaskWithWait -TaskName "RunFixes" -TaskParams $params -FriendlyLabel "Correcoes de Impressora"
    if ($res) {
        $txtConsole.AppendText("`r`n`r`n" + $res.LogText + "`r`n")
        $tabs.SelectedTab = $tabConsole
        $lblStatus.Text = $res.Summary
        [System.Windows.Forms.MessageBox]::Show($res.Summary + "`r`n`r`nApos fechar este aviso, uma nova Inspecao Media sera executada para confirmar as correcoes.", "Correcao Finalizada", "OK", "Information") | Out-Null
        Run-AuditUI "Media"
    }
})

$btnDeepAdm.Add_Click({
    $res = Invoke-ElevatedTaskWithWait -TaskName "AdminAuditExtra" -TaskParams @{} -FriendlyLabel "Auditoria Extra (PrintService, DriverStore e GPO)"
    if ($res) {
        $txtConsole.AppendText("`r`n`r`n" + $res.LogText + "`r`n")
        $tabs.SelectedTab = $tabConsole
        $lblStatus.Text = $res.Summary
        [System.Windows.Forms.MessageBox]::Show($res.Summary + "`r`nVeja todos os detalhes na aba '3. Console PowerShell / CMD e Logs'.", "Auditoria Extra", "OK", "Information") | Out-Null
    }
})

$btnSfcDism.Add_Click({
    $ans = [System.Windows.Forms.MessageBox]::Show("Isso vai abrir uma janela elevada do CMD executando:`r`n1. DISM /Online /Cleanup-Image /RestoreHealth`r`n2. sfc /scannow`r`n`r`nDemora de 5 a 15 minutos e repara arquivos corrompidos do Windows/Spooler. Deseja iniciar?", "Reparo do Sistema (DISM + SFC)", "YesNo", "Question")
    if ($ans -eq [System.Windows.Forms.DialogResult]::Yes) {
        $res = Invoke-ElevatedTaskWithWait -TaskName "RunSfcDism" -TaskParams @{} -FriendlyLabel "DISM + SFC /scannow"
        if ($res) { $lblStatus.Text = $res.Summary }
    }
})

$btnDriversUsb.Add_Click({
    $drvFolder = Join-Path $PendriveDir "Drivers"
    if (-not (Test-Path $drvFolder)) { New-Item -ItemType Directory -Path $drvFolder -Force | Out-Null }
    $ofd = New-Object System.Windows.Forms.OpenFileDialog
    $ofd.InitialDirectory = $drvFolder
    $ofd.Title = "Selecione o instalador offline (.exe) ou arquivo de driver (.inf) no Pendrive"
    $ofd.Filter = "Instaladores e Drivers (*.exe;*.inf)|*.exe;*.inf|Todos os arquivos (*.*)|*.*"
    if ($ofd.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
        $res = Invoke-ElevatedTaskWithWait -TaskName "RunDriverInstaller" -TaskParams @{ InstallerPath = $ofd.FileName } -FriendlyLabel "Instalar Driver Offline"
        if ($res) {
            $txtConsole.AppendText("`r`n`r`n" + $res.LogText + "`r`n")
            $lblStatus.Text = $res.Summary
            [System.Windows.Forms.MessageBox]::Show($res.Summary, "Instalador", "OK", "Information") | Out-Null
        }
    }
})

$btnSaveRep.Add_Click({
    if (-not $script:LastAudit) {
        [System.Windows.Forms.MessageBox]::Show("Execute uma inspecao primeiro.", "Aviso", "OK", "Warning") | Out-Null
        return
    }
    $relDir = Join-Path $PendriveDir "Relatorios"
    $saved = ""
    $full = $txtGuide.Text + "`r`n`r`n=== LOG TECNICO E CONSOLE ===`r`n" + $txtConsole.Text
    try {
        if (-not (Test-Path $relDir)) { New-Item -ItemType Directory -Path $relDir -Force | Out-Null }
        $saved = Join-Path $relDir ("Auditoria_Impressoras_{0}_{1}.txt" -f $env:COMPUTERNAME, (Get-Date -Format "yyyyMMdd_HHmmss"))
        $full | Set-Content -Path $saved -Encoding UTF8
    } catch {
        $saved = Join-Path $env:TEMP ("Auditoria_Impressoras_{0}_{1}.txt" -f $env:COMPUTERNAME, (Get-Date -Format "yyyyMMdd_HHmmss"))
        $full | Set-Content -Path $saved -Encoding UTF8
    }
    $lblStatus.Text = "Relatorio salvo em: $saved"
    [System.Windows.Forms.MessageBox]::Show("Relatorio completo salvo em:`r`n$saved", "Relatorio Salvo", "OK", "Information") | Out-Null
})

$btnCopySol.Add_Click({
    if (-not [string]::IsNullOrWhiteSpace($txtGuide.Text)) {
        [System.Windows.Forms.Clipboard]::SetText($txtGuide.Text)
        $lblStatus.Text = "Relatorio e guia de solucao copiados para a Area de Transferencia!"
        [System.Windows.Forms.MessageBox]::Show("Relatorio copiado! Basta dar Ctrl+V.", "Copiado", "OK", "Information") | Out-Null
    }
})

# Eventos da Aba 4 (Instalador Universal)
$cmbDetected.Add_SelectedIndexChanged({
    $idx = $cmbDetected.SelectedIndex
    if ($idx -ge 0 -and $script:TargetChoices -and $idx -lt $script:TargetChoices.Count) {
        $ch = $script:TargetChoices[$idx]
        $txtModelSearch.Text = $ch.Model
        $txtFinalName.Text   = $ch.FinalName
        $txtPortOrIp.Text    = $ch.PortOrIp
        $cmbConnMode.SelectedIndex = if ($ch.ConnMode -eq "TCPIP") { 1 } elseif ($ch.ConnMode -eq "IPP") { 2 } else { 0 }
    }
})

$btnRefreshTargets.Add_Click({
    $lblStatus.Text = "Detectando impressoras USB e na rede local..."
    $lan = Scan-LanPrinters -OnProgress { param($m) $lblStatus.Text = $m; $statusStrip.Refresh() }
    if ($script:LastAudit) {
        $script:LastAudit.LanPrinters.Clear()
        foreach ($l in $lan) { [void]$script:LastAudit.LanPrinters.Add($l) }
    }
    Populate-ProvisionTargets $script:LastAudit
    $lblStatus.Text = "Deteccao concluida! ($($lan.Count) impressora(s) encontrada(s) na rede)."
})

$btnWebSearch.Add_Click({
    $btnWebSearch.Enabled = $false
    Populate-DriverSearchList $txtModelSearch.Text
    $btnWebSearch.Enabled = $true
})

$btnOpenVendor.Add_Click({
    $q = $txtModelSearch.Text.Trim()
    $url = switch -Regex ($q) {
        "epson|wf-|ecotank|l3\d\d|l4\d\d|m5899" { "https://www.epson.com.br/suporte" }
        "hp|laserjet|officejet|deskjet"         { "https://support.hp.com/br-pt/drivers/printers" }
        "brother|dcp-|mfc-|hl-"                 { "https://www.brother.com.br/suporte" }
        "canon|pixma|imagerunner|maxify|g\d{4}" { "https://www.canon.com.br/suporte" }
        "kyocera|ecosys|taskalfa"               { "https://www.kyoceradocumentsolutions.com/br/pt/support/downloads.html" }
        "ricoh|aficio|sp\s?\d|mp\s?\d"          { "https://support.ricoh.com/" }
        "xerox|phaser|versalink|workcentre"     { "https://www.support.xerox.com/pt-br" }
        "samsung|proxpress|xpress"              { "https://support.hp.com/br-pt/drivers/printers" }
        "lexmark"                               { "https://support.lexmark.com/" }
        "pantum"                                { "https://global.pantum.com/support/download/driver/" }
        default                                 { "https://www.catalog.update.microsoft.com/Search.aspx?q=" + [Uri]::EscapeDataString($q) }
    }
    Start-Process $url
})

$btnCacheOnly.Add_Click({
    if ($lvDrivers.SelectedIndices.Count -eq 0) {
        [System.Windows.Forms.MessageBox]::Show("Pesquise e selecione um driver da Web na lista acima primeiro.", "Aviso", "OK", "Warning") | Out-Null
        return
    }
    $sel = $script:SearchDriverItems[$lvDrivers.SelectedIndices[0]]
    if ($sel.Source -ne "WEB_URL" -and $sel.Source -ne "MS_CATALOG_GUID") {
        [System.Windows.Forms.MessageBox]::Show("O item selecionado ja e local/nativo ($($sel.SourceLbl)). Nao precisa baixar.", "Info", "OK", "Information") | Out-Null
        return
    }
    $cacheDir = Join-Path $PendriveDir "Drivers\Cache_Web"
    if (-not (Test-Path $cacheDir)) { New-Item -ItemType Directory -Path $cacheDir -Force | Out-Null }
    $lblStatus.Text = "Baixando driver para o pendrive ($cacheDir)... Aguarde..."
    $statusStrip.Refresh(); [System.Windows.Forms.Application]::DoEvents()
    try {
        $dlUrl = $sel.Value
        if ($sel.Source -eq "MS_CATALOG_GUID") {
            $body = "updateIDs=" + [Uri]::EscapeDataString("[{`"size`":0,`"languages`":`"`",`"uidInfo`":`"$dlUrl`",`"updateID`":`"$dlUrl`"}]")
            $dlP = @{ Uri = "https://www.catalog.update.microsoft.com/DownloadDialog.aspx"; Method = "Post"; Body = $body; ContentType = "application/x-www-form-urlencoded"; UseBasicParsing = $true; TimeoutSec = 20 }
            if ($CapturedProxyEnable -eq "1" -and $CapturedProxyServer) {
                $pu = if ($CapturedProxyServer -notmatch "^https?://") { "http://$CapturedProxyServer" } else { $CapturedProxyServer }
                $dlP["Proxy"] = $pu; $dlP["ProxyUseDefaultCredentials"] = $true
            }
            $r = Invoke-WebRequest @dlP -ErrorAction Stop
            $cabs = @([regex]::Matches($r.Content, "https?://[^'`"\s]+\.cab") | ForEach-Object { $_.Value } | Select-Object -Unique)
            if ($cabs.Count -eq 0) { throw "Link .cab nao retornado pela Microsoft." }
            $dlUrl = $cabs[0]
        }
        $fname = Split-Path -Leaf ([Uri]$dlUrl).AbsolutePath
        $dest = Join-Path $cacheDir $fname
        $reqP = @{ Uri = $dlUrl; OutFile = $dest; UseBasicParsing = $true; TimeoutSec = 180 }
        if ($CapturedProxyEnable -eq "1" -and $CapturedProxyServer) {
            $pu = if ($CapturedProxyServer -notmatch "^https?://") { "http://$CapturedProxyServer" } else { $CapturedProxyServer }
            $reqP["Proxy"] = $pu; $reqP["ProxyUseDefaultCredentials"] = $true
        }
        Invoke-WebRequest @reqP -ErrorAction Stop
        $lblStatus.Text = "Driver salvo no pendrive: $dest"
        [System.Windows.Forms.MessageBox]::Show("Driver baixado e salvo no pendrive para uso offline!`r`n$dest", "Download Concluido", "OK", "Information") | Out-Null
        Populate-DriverSearchList $txtModelSearch.Text
    } catch {
        $lblStatus.Text = "Falha no download: $($_.Exception.Message)"
        [System.Windows.Forms.MessageBox]::Show("Erro ao baixar driver:`r`n$($_.Exception.Message)", "Erro no Download", "OK", "Error") | Out-Null
    }
})

$btnProvision.Add_Click({
    if ($lvDrivers.SelectedIndices.Count -eq 0) {
        Populate-DriverSearchList $txtModelSearch.Text
    }
    if ($lvDrivers.SelectedIndices.Count -eq 0) {
        [System.Windows.Forms.MessageBox]::Show("Selecione um driver na lista acima antes de instalar.", "Selecione o Driver", "OK", "Warning") | Out-Null
        return
    }
    $sel = $script:SearchDriverItems[$lvDrivers.SelectedIndices[0]]
    $connCode = switch ($cmbConnMode.SelectedIndex) { 1 { "TCPIP" } 2 { "IPP" } default { "USB" } }
    $pName = $txtFinalName.Text.Trim()
    $pPort = $txtPortOrIp.Text.Trim()

    $warnDom = ""
    if ($script:IsDomain -and -not $sel.DomainSafe) {
        $warnDom = "`r`n`r`nATENCAO: Esta maquina esta em DOMINIO ($($script:DomainName)) e o driver selecionado e V3/Workgroup (pode dar erro 0x000007d1). Com o Fallback Automatico marcado, o software trocara automaticamente para um driver compativel se falhar."
    }

    $msg = "Confirmar instalacao e preparo completo da impressora?`r`n`r`n- Nome final: $pName`r`n- Conexao: $connCode ($pPort)`r`n- Driver: $($sel.Name)`r`n- Ambiente: $(if($script:IsDomain){"DOMINIO ($($script:DomainName))"}else{"WORKGROUP"})$warnDom`r`n`r`nSe o Windows pedir seu Login de Suporte (UAC), basta liberar."
    $ans = [System.Windows.Forms.MessageBox]::Show($msg, "Instalar e Deixar Pronta", "YesNo", "Question")
    if ($ans -ne [System.Windows.Forms.DialogResult]::Yes) { return }

    $params = @{
        PrinterName    = $pName
        ConnMode       = $connCode
        PortOrIp       = $pPort
        DriverSource   = $sel.Source
        DriverValue    = $sel.Value
        DriverHint     = $sel.Hint
        IsDomain       = $script:IsDomain
        ProxyEnable    = $CapturedProxyEnable
        ProxyServer    = $CapturedProxyServer
        PreFixSystem   = $chkProvPreFix.Checked
        CleanOldBroken = $chkProvClean.Checked
        SetA4AndDefault= $chkProvA4Def.Checked
        PrintTestPage  = $chkProvTestPg.Checked
        AutoFallback   = $chkProvFallbck.Checked
    }

    $res = Invoke-ElevatedTaskWithWait -TaskName "ProvisionPrinter" -TaskParams $params -FriendlyLabel "Instalar e Preparar Impressora ($pName)"
    if ($res) {
        $txtConsole.AppendText("`r`n`r`n" + $res.LogText + "`r`n")
        $tabs.SelectedTab = $tabConsole
        $lblStatus.Text = $res.Summary
        $icon = if ($res.Success) { "Information" } else { "Error" }
        [System.Windows.Forms.MessageBox]::Show($res.Summary, "Instalacao Finalizada", "OK", $icon) | Out-Null
        Run-AuditUI "Media"
    }
})

$form.Add_Shown({
    $form.Activate()
    try { $split1.SplitterDistance = 160 } catch {}
    $startMode = if ($AutoMode -eq "Completa") { "Completa" } else { "Media" }
    Run-AuditUI $startMode
    Populate-DriverSearchList $txtModelSearch.Text
})

[void]$form.ShowDialog()
