<#
.SYNOPSIS
    Printer Doctor Universal v1.1.0 - Auditoria, Correcao Automatica (1 Clique) e Instalacao Universal (Pendrive).
.DESCRIPTION
    - Layout 100% responsivo (adapta-se a qualquer monitor, inclusive 1366x768 com escala 125%).
    - Seleciona automaticamente todas as correcoes necessarias (0x00000bbb, 0x000007d1, WPP, Ready Print, PostSPUpgrade,
      permissoes spool\PRINTERS, PrintProcessor winprint/RAW, WSD -> TCP/IP fixo com descoberta automatica de IP).
    - Consolida filas duplicadas/quebradas/teste deixando APENAS 1 impressora limpa, pronta, A4, Online e Padrao.
    - Detecta Dominio AD vs Workgroup, pesquisa/baixa drivers via Web/MS Catalog e aguarda Login de Suporte (UAC).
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
# HELPERS COMPARTILHADOS (USADOS TANTO NO MODO NORMAL QUANTO NO MODO ELEVADO)
# ==============================================================================
function Test-TcpMultiCore {
    param([array]$Targets, [int]$TimeoutMs = 900, [switch]$PumpUI)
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
        if ($PumpUI) { try { [System.Windows.Forms.Application]::DoEvents() } catch {} }
        Start-Sleep -Milliseconds 35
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

function Get-WebTitleFast([string]$Ip) {
    try {
        $wr = [System.Net.HttpWebRequest]::Create("http://$Ip/")
        $wr.Proxy = $null
        $wr.Timeout = 1200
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

function Scan-LanPrintersCore {
    param([scriptblock]$OnProgress, [switch]$PumpUI)
    $found = New-Object System.Collections.ArrayList
    $localIp = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" -and $_.InterfaceAlias -notmatch "vEthernet|Loopback|WSL|Docker|Radmin" } |
        Select-Object -First 1 -ExpandProperty IPAddress
    if (-not $localIp -or $localIp -notmatch "^(\d+\.\d+\.\d+)\.") { return $found }
    $prefix = $Matches[1]

    for ($start = 1; $start -le 254; $start += 64) {
        $end = [Math]::Min(254, $start + 63)
        if ($OnProgress) { & $OnProgress "Varrendo rede $prefix.$start..$end (porta 9100 RAW)..." }
        $targets = @()
        for ($i = $start; $i -le $end; $i++) {
            $ip = "$prefix.$i"
            $targets += @{ Key = $ip; Host = $ip; Port = 9100 }
        }
        $res = Test-TcpMultiCore -Targets $targets -TimeoutMs 550 -PumpUI:$PumpUI
        foreach ($kv in $res.GetEnumerator()) {
            if ($kv.Value) {
                $ipFound = $kv.Key
                $title = Get-WebTitleFast $ipFound
                $label = if ($title) { $title } else { "Impressora de Rede (Porta 9100)" }
                [void]$found.Add([PSCustomObject]@{ IP = $ipFound; Model = $label; Port9100 = $true })
            }
        }
    }
    return $found
}

function Resolve-PrinterIpSmart {
    param($PortObj, [string]$PortName, [string]$PrinterName, [switch]$AllowLanScan, [switch]$PumpUI)

    # 1. Propriedade direta da porta TCP/IP
    if ($PortObj -and $PortObj.PrinterHostAddress) {
        $addr = [string]$PortObj.PrinterHostAddress
        if ($addr -match "(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})") { return $Matches[1] }
        try {
            $ip = [Net.Dns]::GetHostAddresses($addr) | Where-Object { $_.AddressFamily -eq "InterNetwork" } | Select-Object -First 1
            if ($ip) { return $ip.IPAddressToString }
        } catch {}
    }

    # 2. IP embutido no nome da porta
    if ($PortName -match "(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})") { return $Matches[1] }

    # 3. Registro WSD Port Monitor (HKLM\...\Monitors\WSD Port\Ports\<PortName>)
    if ($PortName -match "^WSD-") {
        $wsdPortReg = "HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors\WSD Port\Ports\$PortName"
        if (Test-Path $wsdPortReg) {
            $wp = Get-ItemProperty $wsdPortReg -ErrorAction SilentlyContinue
            foreach ($prop in @("PrinterIPAddress", "HostName", "IPAddress", "DeviceUUID")) {
                $v = [string]$wp.$prop
                if ($v -match "(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})") { return $Matches[1] }
            }
        }
        # 4. Registro DAFWSDProvider + Device Parameters (XAddrs / LocationInformation / IPAddress)
        try {
            $wsdKeys = Get-ChildItem "HKLM:\SYSTEM\CurrentControlSet\Enum\SWD\DAFWSDProvider" -Recurse -ErrorAction SilentlyContinue
            foreach ($k in $wsdKeys) {
                $props = Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue
                $dump = ($props.PSObject.Properties | Where-Object { $_.Name -notmatch "^PS" } | ForEach-Object { [string]$_.Value }) -join " "
                if ($dump -match "(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})") {
                    $candIp = $Matches[1]
                    if ($candIp -notlike "127.*" -and $candIp -notlike "0.*") { return $candIp }
                }
            }
        } catch {}
    }

    # 5. Resolver hostname presente no nome da impressora (ex.: EPSON71CE2D, BRW..., NPI...) via DNS/NetBIOS
    if ($PrinterName -match "\b([A-Za-z]{2,12}[0-9A-Fa-f]{4,10})\b") {
        $hostCand = $Matches[1]
        foreach ($tryHost in @($hostCand, "$hostCand.local")) {
            try {
                $ip = [Net.Dns]::GetHostAddresses($tryHost) | Where-Object { $_.AddressFamily -eq "InterNetwork" } | Select-Object -First 1
                if ($ip) { return $ip.IPAddressToString }
            } catch {}
        }
    }

    # 6. Fallback automatico: varredura rapida na sub-rede local porta 9100
    if ($AllowLanScan) {
        $lan = Scan-LanPrintersCore -PumpUI:$PumpUI
        if ($lan.Count -gt 0) {
            # Tentar casar pelo nome/modelo primeiro (ex: EPSON / M5899 / 71CE2D)
            foreach ($l in $lan) {
                if ($PrinterName -and ($l.Model -match "EPSON|M5899|HP|Brother|Canon|Kyocera|Ricoh")) {
                    $brand = ($PrinterName -split "[\s(]+")[0]
                    if ($brand.Length -ge 3 -and $l.Model -match [regex]::Escape($brand.Substring(0, [Math]::Min(5, $brand.Length)))) {
                        return $l.IP
                    }
                }
            }
            return $lan[0].IP
        }
    }
    return ""
}

function Is-VirtualPrinterName([string]$Name, [string]$Port) {
    if ($Name -match "^Microsoft Print to PDF$|^Microsoft XPS Document Writer$|^Fax$|^OneNote|^Send To OneNote|^Adobe PDF|^Foxit") { return $true }
    if ($Port -match "^PORTPROMPT:|^SHRFAX:|^FILE:|^NUL:") { return $true }
    return $false
}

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
        Task        = $ElevatedTask
        Success     = $false
        Summary     = ""
        LogText     = ""
        PrinterName = ""
    }

    try {
        $cfg = $null
        if ($TaskParamsFile -and (Test-Path $TaskParamsFile)) {
            $cfg = Get-Content $TaskParamsFile -Raw -Encoding UTF8 | ConvertFrom-Json
        }

        function Export-PrintRegBackup {
            $backupDir = Join-Path $PendriveDir "Backups"
            try { if (-not (Test-Path $backupDir)) { New-Item -ItemType Directory -Path $backupDir -Force | Out-Null } } catch {
                $backupDir = Join-Path $env:TEMP "PrinterDoctor_Backups"
                New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
            }
            $stamp = (Get-Date).ToString("yyyyMMdd_HHmmss")
            $b1 = Join-Path $backupDir ("Print_{0}_{1}.reg" -f $env:COMPUTERNAME, $stamp)
            $b2 = Join-Path $backupDir ("PoliciesPrinters_{0}_{1}.reg" -f $env:COMPUTERNAME, $stamp)
            cmd.exe /c "reg export `"HKLM\SYSTEM\CurrentControlSet\Control\Print`" `"$b1`" /y" 2>&1 | Out-Null
            cmd.exe /c "reg export `"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers`" `"$b2`" /y" 2>&1 | Out-Null
            Add-ExecLog "Backup automatico do Registro salvo em: $backupDir"
        }

        function Repair-SpoolerAnd0bbbCore {
            Add-ExecLog "--- Reparando Spooler, permissoes (fix 0x00000bbb), WPP e PostSPUpgrade (fix 0x000007d1) ---"
            # 1. Desativar WPP + Ready Print
            $wppPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\WPP"
            if (-not (Test-Path $wppPath)) { New-Item -Path $wppPath -Force | Out-Null }
            New-ItemProperty -Path $wppPath -Name "WindowsProtectedPrintMode" -Value 0 -PropertyType DWord -Force | Out-Null
            New-ItemProperty -Path $wppPath -Name "WindowsProtectedPrintGroupPolicyState" -Value 0 -PropertyType DWord -Force | Out-Null
            Remove-ItemProperty -Path $wppPath -Name "EnabledBy" -ErrorAction SilentlyContinue

            # Desativar gerenciamento automatico de padrao para usuario atual
            $winKey = "HKCU:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows"
            if (Test-Path $winKey) {
                New-ItemProperty -Path $winKey -Name "LegacyDefaultPrinterMode" -Value 1 -PropertyType DWord -Force | Out-Null
            }

            # 2. Remover PostSPUpgrade (0x000007d1) + garantir winprint
            $postSp = "HKLM:\SYSTEM\CurrentControlSet\Control\Print\PostSPUpgrade"
            if (Test-Path $postSp) {
                Remove-Item -Path $postSp -Recurse -Force -ErrorAction SilentlyContinue
                Add-ExecLog "OK: Chave PostSPUpgrade removida."
            }
            $wpKey = "HKLM:\SYSTEM\CurrentControlSet\Control\Print\Environments\Windows x64\Print Processors\winprint"
            if (-not (Test-Path $wpKey)) { New-Item -Path $wpKey -Force | Out-Null }
            New-ItemProperty -Path $wpKey -Name "Driver" -Value "winprint.dll" -PropertyType String -Force | Out-Null

            # 3. Verificar DefaultSpoolDirectory (causa direta de 0x00000bbb!)
            $printersDir = "$env:SystemRoot\System32\spool\PRINTERS"
            $pRoot = "HKLM:\SYSTEM\CurrentControlSet\Control\Print\Printers"
            if (Test-Path $pRoot) {
                New-ItemProperty -Path $pRoot -Name "DefaultSpoolDirectory" -Value $printersDir -PropertyType String -Force | Out-Null
            }

            # 4. Parar Spooler, limpar spool\PRINTERS e restaurar permissoes ACL (fix direto do 0x00000bbb!)
            cmd.exe /c "net stop spooler /y" 2>&1 | Out-Null
            Start-Sleep -Milliseconds 700
            if (-not (Test-Path $printersDir)) { New-Item -ItemType Directory -Path $printersDir -Force | Out-Null }
            $stale = @(Get-ChildItem $printersDir -Force -ErrorAction SilentlyContinue)
            foreach ($f in $stale) { Remove-Item $f.FullName -Force -Recurse -ErrorAction SilentlyContinue }
            Add-ExecLog "OK: Removidos $($stale.Count) arquivo(s) travado(s) em spool\PRINTERS."

            # Restaurar permissoes corretas em spool\PRINTERS (SYSTEM, Administrators, Authenticated Users escrita para spool)
            cmd.exe /c "icacls `"$printersDir`" /grant *S-1-5-18:(OI)(CI)F /grant *S-1-5-32-544:(OI)(CI)F /grant *S-1-5-11:(OI)(CI)M /T /C" 2>&1 | Out-Null
            # Garantir tambem permissao em C:\Windows\Temp (alguns drivers Epson/V4 criam arquivos temporarios la durante StartDocPrinter)
            $winTemp = "$env:SystemRoot\Temp"
            if (Test-Path $winTemp) {
                cmd.exe /c "icacls `"$winTemp`" /grant *S-1-5-18:(OI)(CI)F /grant *S-1-5-32-544:(OI)(CI)F /grant *S-1-5-11:(OI)(CI)M /C" 2>&1 | Out-Null
            }
            Add-ExecLog "OK: Permissoes ACL restauradas em $printersDir e $winTemp (fix 0x00000bbb)."

            # Restaurar eventuais dispositivos PnP essenciais (ex: Fila de Impressao da Raiz)
            pnputil.exe /scan-devices 2>&1 | Out-Null
            Add-ExecLog "OK: pnputil /scan-devices executado para garantir Fila de Impressao da Raiz integra."

            # 5. Iniciar servicos dependentes e Spooler
            Set-Service -Name Spooler -StartupType Automatic -ErrorAction SilentlyContinue
            foreach ($dep in @("RPCSS", "FDResPub", "fdPHost")) {
                $s = Get-Service -Name $dep -ErrorAction SilentlyContinue
                if ($s -and $s.Status -ne "Running") { Start-Service -Name $dep -ErrorAction SilentlyContinue }
            }
            $stOut = (cmd.exe /c "net start spooler" 2>&1 | Out-String).Trim()
            Start-Sleep -Milliseconds 800
            Add-ExecLog "Spooler iniciado: $stOut"
        }

        function Get-SafeInboxDriverCore([string]$mode) {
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

        function Configure-PrinterReadyForEndUser([string]$pName, [bool]$printTest) {
            # Verificar PrintProcessor e SpoolDirectory da fila (so altera para winprint se o configurado estiver ausente/corrompido!)
            $prReg = "HKLM:\SYSTEM\CurrentControlSet\Control\Print\Printers\$pName"
            if (Test-Path $prReg) {
                $prProps = Get-ItemProperty $prReg -ErrorAction SilentlyContinue
                $curPP = [string]$prProps."Print Processor"
                $ppRegKey = "HKLM:\SYSTEM\CurrentControlSet\Control\Print\Environments\Windows x64\Print Processors\$curPP"
                $ppValid = (-not [string]::IsNullOrWhiteSpace($curPP)) -and (Test-Path $ppRegKey)
                if (-not $ppValid) {
                    New-ItemProperty -Path $prReg -Name "Print Processor" -Value "winprint" -PropertyType String -Force -ErrorAction SilentlyContinue | Out-Null
                    New-ItemProperty -Path $prReg -Name "Datatype" -Value "RAW" -PropertyType String -Force -ErrorAction SilentlyContinue | Out-Null
                    Add-ExecLog "OK: PrintProcessor ausente ('$curPP') restaurado para 'winprint' / 'RAW' em '$pName'."
                } else {
                    Add-ExecLog "OK: PrintProcessor '$curPP' integro mantido em '$pName'."
                }
                # Limpar SpoolDirectory individual invalido (causa 0x00000bbb!)
                $spDir = [string]$prProps.SpoolDirectory
                if (-not [string]::IsNullOrWhiteSpace($spDir) -and -not (Test-Path $spDir)) {
                    Set-ItemProperty -Path $prReg -Name "SpoolDirectory" -Value "" -ErrorAction SilentlyContinue
                    Add-ExecLog "OK: SpoolDirectory invalido ('$spDir') limpo em '$pName'."
                }
            }
            try {
                Set-PrintConfiguration -PrinterName $pName -PaperSize A4 -ErrorAction SilentlyContinue
                Add-ExecLog "OK: Papel definido para A4."
            } catch {}
            try {
                $wmiPr = Get-CimInstance Win32_Printer -Filter ("Name='" + ($pName -replace "'","''") + "'") -ErrorAction SilentlyContinue
                if ($wmiPr) {
                    if ($wmiPr.WorkOffline) { Set-CimInstance -InputObject $wmiPr -Property @{ WorkOffline = $false } -ErrorAction SilentlyContinue }
                    Invoke-CimMethod -InputObject $wmiPr -MethodName Resume -ErrorAction SilentlyContinue | Out-Null
                    Invoke-CimMethod -InputObject $wmiPr -MethodName SetDefaultPrinter -ErrorAction SilentlyContinue | Out-Null
                }
                cmd.exe /c "rundll32 printui.dll,PrintUIEntry /y /n `"$pName`"" 2>&1 | Out-Null
                Add-ExecLog "OK: '$pName' garantida ONLINE, sem pausa e definida como PADRAO."
            } catch {}
            # Nota: a Pagina de Teste e enviada pela sessao interativa do operador logado logo apos concluir esta etapa elevada!
        }

        function Remove-AllDuplicatePhysicalPrinters([string]$keepName) {
            Add-ExecLog "--- Consolidando filas: removendo duplicadas, WSD instaveis, copias e filas de teste ---"
            $all = @(Get-Printer -ErrorAction SilentlyContinue)
            $removed = 0
            foreach ($pr in $all) {
                if (Is-VirtualPrinterName $pr.Name $pr.PortName) { continue }
                if ($keepName -and $pr.Name -eq $keepName) { continue }
                Add-ExecLog "Removendo fila redundante/quebrada: '$($pr.Name)' (Porta: $($pr.PortName), Driver: $($pr.DriverName))"
                Remove-Printer -Name $pr.Name -ErrorAction SilentlyContinue
                $removed++
            }
            # Remover apenas filas PnP fantasmas/desconectadas (NUNCA remover SWD\PRINTENUM\PRINTQUEUES / Fila de Impressao da Raiz!)
            try {
                $ghostQueues = @(Get-PnpDevice -Class PrintQueue -ErrorAction SilentlyContinue | Where-Object {
                    $_.InstanceId -match "^SWD\\PRINTENUM\\\{" -and
                    $_.Status -ne "OK" -and
                    $_.FriendlyName -notmatch "Fila de Impress|Root Print Queue|Microsoft Print to PDF|Microsoft XPS|Fax|OneNote" -and
                    (-not $keepName -or $_.FriendlyName -ne $keepName)
                })
                foreach ($gq in $ghostQueues) {
                    pnputil.exe /remove-device "$($gq.InstanceId)" 2>&1 | Out-Null
                    Add-ExecLog "Removida fila PnP fantasma: $($gq.FriendlyName)"
                }
            } catch {}
            Add-ExecLog "OK: Total de filas fisicas redundantes removidas: $removed."
        }

        switch ($ElevatedTask) {
            # ==================================================================
            # CORRECAO AUTOMATICA COMPLETA (1 CLIQUE — ZERO CHECKBOXES MANUAIS!)
            # ==================================================================
            "AutoFixEverything" {
                Export-PrintRegBackup
                Add-ExecLog "=== CORRECAO AUTOMATICA INTELIGENTE (MODO 1 CLIQUE) ==="

                # 1. Reparo base: WPP, Ready Print, PostSPUpgrade (0x000007d1), winprint, permissoes spool\PRINTERS (0x00000bbb), Spooler
                Repair-SpoolerAnd0bbbCore

                # 2. Se detectado erro de compartilhamento (0x0000011b / 0x0709 / 0x0bcb), aplicar correcao RPC/PointAndPrint
                if ($cfg.FixSharedNet) {
                    Add-ExecLog "--- Aplicando correcoes de rede compartilhada (0x0000011b / 0x00000709 / 0x00000bcb) ---"
                    New-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Print" -Name "RpcAuthnLevelPrivacyEnabled" -Value 0 -PropertyType DWord -Force | Out-Null
                    $rpcKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\RPC"
                    if (-not (Test-Path $rpcKey)) { New-Item -Path $rpcKey -Force | Out-Null }
                    New-ItemProperty -Path $rpcKey -Name "RpcUseNamedPipeProtocol" -Value 1 -PropertyType DWord -Force | Out-Null
                    $papKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint"
                    if (-not (Test-Path $papKey)) { New-Item -Path $papKey -Force | Out-Null }
                    New-ItemProperty -Path $papKey -Name "RestrictDriverInstallationToAdministrators" -Value 0 -PropertyType DWord -Force | Out-Null
                    Add-ExecLog "OK: Politicas RPC/PointAndPrint ajustadas."
                }

                # 3. Se houver flags presas em HKLM\SYSTEM\Setup, zerar preventivamente
                if ($cfg.FixSetupFlags) {
                    $setupKey = "HKLM:\SYSTEM\Setup"
                    foreach ($v in @("OOBEInProgress", "SetupPhase", "SetupType", "SystemSetupInProgress")) {
                        $cur = (Get-ItemProperty $setupKey -Name $v -ErrorAction SilentlyContinue).$v
                        if ($null -ne $cur -and $cur -ne 0) {
                            Set-ItemProperty -Path $setupKey -Name $v -Value 0 -ErrorAction SilentlyContinue
                            Add-ExecLog "OK: Flag de boot $v zerada."
                        }
                    }
                }

                # 4. Descobrir a impressora fisica alvo (USB real OU Rede IP resolvido automaticamente!)
                Add-ExecLog "--- Identificando a impressora fisica principal e melhor porta ---"
                $portsMap = @{}
                Get-PrinterPort -ErrorAction SilentlyContinue | ForEach-Object { $portsMap[$_.Name] = $_ }
                $physPrinters = @(Get-Printer -ErrorAction SilentlyContinue | Where-Object { -not (Is-VirtualPrinterName $_.Name $_.PortName) })

                $targetName   = ""
                $targetDriver = ""
                $targetMode   = ""   # USB | TCPIP
                $targetPort   = ""
                $targetIp     = ""

                # Checar primeiro se existe porta USB00x fisicamente ativa (dispositivo USB Printing Support presente!)
                $usbPrintPresent = @(Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | Where-Object {
                    $_.FriendlyName -match "Suporte de Impress|USB Printing Support" -or ($_.InstanceId -match "^USBPRINT\\")
                }).Count -gt 0

                $usbPrinterObj = $physPrinters | Where-Object { $_.PortName -match "^USB00" -and $_.Name -notmatch "TESTE_DIAGNOSTICO" } | Select-Object -First 1
                $tcpPrinterObj = $physPrinters | Where-Object { $_.PortName -match "^IP_|\d+\.\d+\.\d+\.\d+" } | Select-Object -First 1
                $wsdPrinterObj = $physPrinters | Where-Object { $_.PortName -match "^WSD-" } | Select-Object -First 1

                # Se ha impressora de rede (TCP/IP ou WSD), resolver IP real automaticamente (incluindo scan LAN se precisar!)
                if ($tcpPrinterObj) {
                    $targetIp = Resolve-PrinterIpSmart -PortObj $portsMap[$tcpPrinterObj.PortName] -PortName $tcpPrinterObj.PortName -PrinterName $tcpPrinterObj.Name -AllowLanScan
                    $targetMode = "TCPIP"
                    $targetName = ($tcpPrinterObj.Name -replace "\s*\(Copiar\s*\d+\)","").Trim()
                    $targetDriver = $tcpPrinterObj.DriverName
                } elseif ($usbPrintPresent -and $usbPrinterObj) {
                    $targetMode = "USB"
                    $targetPort = $usbPrinterObj.PortName
                    $targetName = ($usbPrinterObj.Name -replace "\s*\(Copiar\s*\d+\)","").Trim()
                    $targetDriver = $usbPrinterObj.DriverName
                    Add-ExecLog "Impressora USB fisica conectada detectada: '$targetName' em $targetPort."
                } elseif ($wsdPrinterObj) {
                    Add-ExecLog "Impressora em porta WSD detectada ('$($wsdPrinterObj.Name)'). Resolvendo IP real (Registro/DNS/Rede)..."
                    $targetIp = Resolve-PrinterIpSmart -PortObj $portsMap[$wsdPrinterObj.PortName] -PortName $wsdPrinterObj.PortName -PrinterName $wsdPrinterObj.Name -AllowLanScan
                    if ($targetIp) {
                        $targetMode = "TCPIP"
                        $targetName = ($wsdPrinterObj.Name -replace "\s*\(Copiar\s*\d+\)","").Trim()
                        $targetDriver = $wsdPrinterObj.DriverName
                        Add-ExecLog "OK: IP real da impressora WSD descoberto: $targetIp!"
                    } elseif ($usbPrinterObj) {
                        $targetMode = "USB"
                        $targetPort = $usbPrinterObj.PortName
                        $targetName = ($usbPrinterObj.Name -replace "\s*\(Copiar\s*\d+\)","").Trim()
                        $targetDriver = $usbPrinterObj.DriverName
                    }
                } elseif ($usbPrinterObj) {
                    $targetMode = "USB"
                    $targetPort = $usbPrinterObj.PortName
                    $targetName = ($usbPrinterObj.Name -replace "\s*\(Copiar\s*\d+\)","").Trim()
                    $targetDriver = $usbPrinterObj.DriverName
                } else {
                    # Nenhuma fila fisica valida: procurar USB fisica ou impressora na LAN
                    $usbP = Get-PrinterPort -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "^USB00" } | Select-Object -First 1
                    if ($usbPrintPresent -and $usbP) {
                        $targetMode = "USB"; $targetPort = $usbP.Name; $targetName = "Impressora Principal"
                    } else {
                        $lan = Scan-LanPrintersCore
                        if ($lan.Count -gt 0) {
                            $targetMode = "TCPIP"; $targetIp = $lan[0].IP; $targetName = $lan[0].Model
                            Add-ExecLog "Impressora descoberta na rede local: $targetName ($targetIp)."
                        }
                    }
                }

                # 5. Desativar SNMP em todas as portas TCP/IP existentes
                foreach ($pt in @(Get-PrinterPort -ErrorAction SilentlyContinue | Where-Object { $_.PrinterHostAddress })) {
                    $regPort = "HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors\Standard TCP/IP Port\Ports\$($pt.Name)"
                    if (Test-Path $regPort) {
                        New-ItemProperty -Path $regPort -Name "SNMP Enabled" -Value 0 -PropertyType DWord -Force -ErrorAction SilentlyContinue | Out-Null
                    }
                }

                # 6. Consolidar em APENAS 1 impressora limpa!
                if ($targetMode -eq "TCPIP" -and $targetIp) {
                    $finalPort = "IP_$targetIp"
                    if (-not (Get-PrinterPort -Name $finalPort -ErrorAction SilentlyContinue)) {
                        Add-PrinterPort -Name $finalPort -PrinterHostAddress $targetIp -PortNumber 9100 -ErrorAction Stop
                        Add-ExecLog "OK: Porta Standard TCP/IP criada: $finalPort (RAW 9100)."
                    }
                    $regPort = "HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors\Standard TCP/IP Port\Ports\$finalPort"
                    if (Test-Path $regPort) {
                        New-ItemProperty -Path $regPort -Name "SNMP Enabled" -Value 0 -PropertyType DWord -Force -ErrorAction SilentlyContinue | Out-Null
                        Add-ExecLog "OK: SNMP Status desativado em $finalPort."
                    }
                    $targetPort = $finalPort
                }

                if ($targetPort) {
                    # Escolher o melhor driver ja instalado: prioriza SEMPRE PCL6/Universal oficial da fabricante (evita 0x00000bbb do generico Microsoft em USB!)
                    $isDom = [bool]$cfg.IsDomain
                    $allDrvs = @(Get-PrinterDriver -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name)
                    $chosenDrv = $null

                    $vendorPcl6 = $allDrvs | Where-Object { $_ -match "PCL6|Universal" -and $_ -notmatch "^Microsoft|Generic|Fax|XPS|PDF" } | Select-Object -First 1
                    $vendorAny  = $allDrvs | Where-Object { $_ -notmatch "^Microsoft|Generic|Fax|XPS|PDF|Remote Desktop|OneNote" } | Select-Object -First 1

                    if ($vendorPcl6) {
                        $chosenDrv = $vendorPcl6
                        Add-ExecLog "Driver oficial PCL6/Universal selecionado: '$chosenDrv'."
                    } elseif ($targetDriver -and ($allDrvs -contains $targetDriver) -and $targetDriver -notmatch "^Microsoft") {
                        $chosenDrv = $targetDriver
                        Add-ExecLog "Driver oficial da impressora selecionado: '$chosenDrv'."
                    } elseif ($vendorAny) {
                        $chosenDrv = $vendorAny
                        Add-ExecLog "Driver oficial disponivel selecionado: '$chosenDrv'."
                    } else {
                        $chosenDrv = Get-SafeInboxDriverCore $targetMode
                        Add-ExecLog "Nenhum driver da fabricante encontrado — usando nativo '$chosenDrv'."
                    }

                    # Remover TODAS as filas fisicas duplicadas/WSD/teste antes de criar a fila unica!
                    Remove-AllDuplicatePhysicalPrinters ""

                    Restart-Service -Name Spooler -Force -ErrorAction SilentlyContinue
                    Start-Sleep -Milliseconds 800

                    # Criar a UNICA impressora limpa e testar configuracao (se der 0x000007d1 ou 0x00000bbb, troca a MESMA fila para Microsoft PCL6 Class Driver!)
                    $cleanName = if ([string]::IsNullOrWhiteSpace($targetName)) { "Impressora Principal" } else { $targetName }
                    $okCreated = $false
                    try {
                        Add-Printer -Name $cleanName -DriverName $chosenDrv -PortName $targetPort -ErrorAction Stop
                        Configure-PrinterReadyForEndUser $cleanName $false
                        # Validar configuracao da fila (detecta 0x000007d1 imediatamente!)
                        $null = Get-PrintConfiguration -PrinterName $cleanName -ErrorAction Stop
                        $okCreated = $true
                        Add-ExecLog "OK: Unica impressora criada e validada: '$cleanName' | Driver: '$chosenDrv' | Porta: '$targetPort'."
                    } catch {
                        Add-ExecLog "AVISO: Driver '$chosenDrv' falhou na validacao ($($_.Exception.Message)). Trocando a MESMA fila para driver nativo seguro de Dominio..."
                        $fbDrv = Get-SafeInboxDriverCore $targetMode
                        Remove-Printer -Name $cleanName -ErrorAction SilentlyContinue
                        Add-Printer -Name $cleanName -DriverName $fbDrv -PortName $targetPort -ErrorAction Stop
                        Configure-PrinterReadyForEndUser $cleanName $false
                        $chosenDrv = $fbDrv
                        $okCreated = $true
                        Add-ExecLog "OK: Unica impressora consolidada com driver seguro '$chosenDrv' na porta '$targetPort'!"
                    }

                    if ($okCreated) {
                        Restart-Service -Name Spooler -Force -ErrorAction SilentlyContinue
                        Start-Sleep -Milliseconds 600
                        Configure-PrinterReadyForEndUser $cleanName $false
                        $res.PrinterName = $cleanName
                    }
                    $res.Summary = "Correcao automatica concluida! Mantida APENAS 1 impressora limpa: '$cleanName' (Porta: $targetPort | Driver: $chosenDrv)."
                } else {
                    # Se nenhuma impressora fisica foi encontrada, apenas limpou duplicadas/Spooler/WPP/permissoes
                    Remove-AllDuplicatePhysicalPrinters ""
                    $res.Summary = "Spooler, permissoes (0x00000bbb), WPP e registro (0x000007d1) corrigidos! Nenhuma impressora fisica conectada (USB/Rede) foi detectada — conecte o cabo ou use a Aba 4 para informar o IP."
                }
                $res.Success = $true
            }

            "PurgeDriverStoreOnly" {
                Export-PrintRegBackup
                Add-ExecLog "=== LIMPEZA PROFUNDA DE PACOTES EPSON / DRIVERS NO DRIVERSTORE ==="
                Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match "^E_|Epson|EPW|EEventManager" } | Stop-Process -Force -ErrorAction SilentlyContinue
                Remove-AllDuplicatePhysicalPrinters ""
                Restart-Service -Name Spooler -Force -ErrorAction SilentlyContinue
                Start-Sleep -Seconds 1
                foreach ($ed in @(Get-PrinterDriver -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "EPSON" })) {
                    Add-ExecLog "Removendo driver registrado: $($ed.Name)"
                    Remove-PrinterDriver -Name $ed.Name -RemoveFromDriverStore -ErrorAction SilentlyContinue
                }
                cmd.exe /c "net stop spooler /y" 2>&1 | Out-Null
                Start-Sleep -Milliseconds 600
                $pnpRaw = (pnputil.exe /enum-drivers 2>&1 | Out-String)
                $cnt = 0
                foreach ($blk in ($pnpRaw -split "(\r?\n){2,}")) {
                    if ($blk -match "EPSON|Seiko Epson|e1wf" -and $blk -match "(oem\d+\.inf)") {
                        $oem = $Matches[1]
                        $out = (pnputil.exe /delete-driver $oem /uninstall /force 2>&1 | Out-String).Trim()
                        Add-ExecLog "pnputil /delete-driver $oem /uninstall /force => $($out -replace '\r?\n',' | ')"
                        $cnt++
                    }
                }
                cmd.exe /c "net start spooler" 2>&1 | Out-Null
                $res.Success = $true
                $res.Summary = "Limpeza profunda concluida ($cnt pacote(s) Epson removidos do DriverStore). Agora use a Aba 4 para instalar 1 impressora limpa!"
            }

            "ProvisionPrinter" {
                Export-PrintRegBackup
                $pName     = [string]$cfg.PrinterName
                $connMode  = [string]$cfg.ConnMode
                $portOrIp  = [string]$cfg.PortOrIp
                $drvSource = [string]$cfg.DriverSource
                $drvValue  = [string]$cfg.DriverValue
                $drvHint   = [string]$cfg.DriverHint
                $proxySrv  = [string]$cfg.ProxyServer
                $proxyEn   = [string]$cfg.ProxyEnable

                if ([string]::IsNullOrWhiteSpace($pName)) { $pName = "Impressora Principal" }
                Add-ExecLog "=== INSTALACAO UNIVERSAL (1 IMPRESSORA PRONTA PARA USO FINAL) ==="
                Add-ExecLog "Alvo: '$pName' | Conexao: $connMode ($portOrIp) | Driver: $drvSource ($drvValue)"

                # 1. Pre-reparo completo (0x00000bbb + 0x000007d1 + WPP + permissoes spool\PRINTERS)
                Repair-SpoolerAnd0bbbCore

                # 2. Manter APENAS 1 impressora (remove duplicadas/quebradas/WSD/teste)
                if ($cfg.CleanOldBroken) {
                    Remove-AllDuplicatePhysicalPrinters ""
                }

                # 3. Preparar Porta
                $finalPort = $portOrIp
                if ($connMode -eq "TCPIP") {
                    if ($portOrIp -notmatch "^\d{1,3}(\.\d{1,3}){3}$") { throw "Informe um IP valido para Rede TCP/IP (ex.: 192.168.0.50)." }
                    $finalPort = "IP_$portOrIp"
                    if (-not (Get-PrinterPort -Name $finalPort -ErrorAction SilentlyContinue)) {
                        Add-PrinterPort -Name $finalPort -PrinterHostAddress $portOrIp -PortNumber 9100 -ErrorAction Stop
                        Add-ExecLog "OK: Porta Standard TCP/IP criada: $finalPort (RAW 9100)."
                    }
                    $regPort = "HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors\Standard TCP/IP Port\Ports\$finalPort"
                    if (Test-Path $regPort) {
                        New-ItemProperty -Path $regPort -Name "SNMP Enabled" -Value 0 -PropertyType DWord -Force -ErrorAction SilentlyContinue | Out-Null
                    }
                } elseif ($connMode -eq "IPP") {
                    if ($portOrIp -match "^\d{1,3}(\.\d{1,3}){3}$") { $finalPort = "http://${portOrIp}:631/ipp/print" }
                    if (-not (Get-PrinterPort -Name $finalPort -ErrorAction SilentlyContinue)) {
                        Add-PrinterPort -Name $finalPort -ErrorAction SilentlyContinue
                    }
                } else {
                    if ([string]::IsNullOrWhiteSpace($finalPort)) {
                        $uPort = Get-PrinterPort -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "^USB00" } | Select-Object -First 1
                        if ($uPort) { $finalPort = $uPort.Name }
                    }
                    if ([string]::IsNullOrWhiteSpace($finalPort)) { throw "Nenhuma porta USB00x detectada. Conecte a impressora ligada." }
                }

                # 4. Baixar (se Web) e instalar driver
                $cacheRoot = Join-Path $PendriveDir "Drivers\Cache_Web"
                try { if (-not (Test-Path $cacheRoot)) { New-Item -ItemType Directory -Path $cacheRoot -Force | Out-Null } } catch {
                    $cacheRoot = Join-Path $env:TEMP "PrinterDoctor_Cache"
                    New-Item -ItemType Directory -Path $cacheRoot -Force | Out-Null
                }

                function Get-WebFile([string]$url, [string]$destFile) {
                    $reqP = @{ Uri = $url; OutFile = $destFile; UseBasicParsing = $true; TimeoutSec = 120 }
                    if ($proxyEn -eq "1" -and -not [string]::IsNullOrWhiteSpace($proxySrv)) {
                        $pu = if ($proxySrv -notmatch "^https?://") { "http://$proxySrv" } else { $proxySrv }
                        $reqP["Proxy"] = $pu; $reqP["ProxyUseDefaultCredentials"] = $true
                        Add-ExecLog "Baixando via proxy ($pu): $url"
                    } else { Add-ExecLog "Baixando direto: $url" }
                    Invoke-WebRequest @reqP -ErrorAction Stop
                }

                function Install-InfDriver([string]$infPath, [string]$hintName) {
                    $before = @(Get-PrinterDriver -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name)
                    $pnpOut = (pnputil.exe /add-driver "$infPath" /install 2>&1 | Out-String).Trim()
                    Add-ExecLog "pnputil $(Split-Path -Leaf $infPath) => $($pnpOut -replace '\r?\n',' | ')"
                    $cands = New-Object System.Collections.ArrayList
                    if ($hintName) { [void]$cands.Add($hintName) }
                    foreach ($ln in (Get-Content $infPath -ErrorAction SilentlyContinue)) {
                        if ($ln -match '^\s*"([^"]{4,90})"\s*=\s*[^,]+,') {
                            $mn = $Matches[1].Trim()
                            if ($mn -notmatch "^%|Provider|Manufacturer|Disk" -and -not $cands.Contains($mn)) { [void]$cands.Add($mn) }
                        }
                    }
                    foreach ($c in $cands) {
                        try { Add-PrinterDriver -Name $c -ErrorAction Stop; return $c } catch {}
                    }
                    $after = @(Get-PrinterDriver -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name)
                    $added = @($after | Where-Object { $before -notcontains $_ })
                    if ($added.Count -gt 0) { return $added[0] }
                    return $null
                }

                $installedDrv = $null
                try {
                    if ($drvSource -eq "MS_CATALOG_GUID" -and $drvValue) {
                        $body = "updateIDs=" + [Uri]::EscapeDataString("[{`"size`":0,`"languages`":`"`",`"uidInfo`":`"$drvValue`",`"updateID`":`"$drvValue`"}]")
                        $dlP = @{ Uri = "https://www.catalog.update.microsoft.com/DownloadDialog.aspx"; Method = "Post"; Body = $body; ContentType = "application/x-www-form-urlencoded"; UseBasicParsing = $true; TimeoutSec = 20 }
                        if ($proxyEn -eq "1" -and $proxySrv) {
                            $pu = if ($proxySrv -notmatch "^https?://") { "http://$proxySrv" } else { $proxySrv }
                            $dlP["Proxy"] = $pu; $dlP["ProxyUseDefaultCredentials"] = $true
                        }
                        $dlResp = Invoke-WebRequest @dlP -ErrorAction Stop
                        $cabUrls = @([regex]::Matches($dlResp.Content, "https?://[^'`"\s]+\.cab") | ForEach-Object { $_.Value } | Select-Object -Unique)
                        if ($cabUrls.Count -eq 0) { throw "Nenhum .cab encontrado para este GUID." }
                        $subDir = Join-Path $cacheRoot ("MSCat_" + $drvValue.Substring(0,8))
                        if (-not (Test-Path $subDir)) { New-Item -ItemType Directory -Path $subDir -Force | Out-Null }
                        $cabLocal = Join-Path $subDir (Split-Path -Leaf ([Uri]$cabUrls[0]).AbsolutePath)
                        if (-not (Test-Path $cabLocal)) { Get-WebFile $cabUrls[0] $cabLocal }
                        $extDir = Join-Path $subDir "extracted"
                        if (-not (Test-Path $extDir)) { New-Item -ItemType Directory -Path $extDir -Force | Out-Null }
                        cmd.exe /c "expand.exe `"$cabLocal`" -F:* `"$extDir`"" 2>&1 | Out-Null
                        foreach ($inf in @(Get-ChildItem $extDir -Recurse -Filter "*.inf" -ErrorAction SilentlyContinue)) {
                            $got = Install-InfDriver $inf.FullName $drvHint
                            if ($got) { $installedDrv = $got; break }
                        }
                    } elseif ($drvSource -eq "WEB_URL" -and $drvValue) {
                        $localFile = Join-Path $cacheRoot (Split-Path -Leaf ([Uri]$drvValue).AbsolutePath)
                        if (-not (Test-Path $localFile)) { Get-WebFile $drvValue $localFile }
                        $drvValue = $localFile
                        $drvSource = if ($localFile -match "\.cab$") { "LOCAL_CAB" } elseif ($localFile -match "\.zip$") { "LOCAL_ZIP" } else { "LOCAL_EXE" }
                    }

                    if ($drvSource -eq "LOCAL_CAB" -and (Test-Path $drvValue)) {
                        $extDir = Join-Path $env:TEMP ("pdoc_cab_" + [Guid]::NewGuid().ToString("N").Substring(0,8))
                        New-Item -ItemType Directory -Path $extDir -Force | Out-Null
                        cmd.exe /c "expand.exe `"$drvValue`" -F:* `"$extDir`"" 2>&1 | Out-Null
                        foreach ($inf in @(Get-ChildItem $extDir -Recurse -Filter "*.inf" -ErrorAction SilentlyContinue)) {
                            $got = Install-InfDriver $inf.FullName $drvHint
                            if ($got) { $installedDrv = $got; break }
                        }
                    } elseif ($drvSource -eq "LOCAL_ZIP" -and (Test-Path $drvValue)) {
                        $extDir = Join-Path $env:TEMP ("pdoc_zip_" + [Guid]::NewGuid().ToString("N").Substring(0,8))
                        Expand-Archive -Path $drvValue -DestinationPath $extDir -Force -ErrorAction Stop
                        foreach ($inf in @(Get-ChildItem $extDir -Recurse -Filter "*.inf" -ErrorAction SilentlyContinue)) {
                            $got = Install-InfDriver $inf.FullName $drvHint
                            if ($got) { $installedDrv = $got; break }
                        }
                    } elseif ($drvSource -eq "LOCAL_INF" -and (Test-Path $drvValue)) {
                        $installedDrv = Install-InfDriver $drvValue $drvHint
                    } elseif ($drvSource -eq "LOCAL_EXE" -and (Test-Path $drvValue)) {
                        $extDir = Join-Path $env:TEMP ("pdoc_exe_" + [Guid]::NewGuid().ToString("N").Substring(0,8))
                        New-Item -ItemType Directory -Path $extDir -Force | Out-Null
                        $sevenZip = @("$env:ProgramFiles\7-Zip\7z.exe", "${env:ProgramFiles(x86)}\7-Zip\7z.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
                        if ($sevenZip) { & $sevenZip x "$drvValue" "-o$extDir" -y 2>&1 | Out-Null }
                        else { tar.exe -xf "$drvValue" -C "$extDir" 2>&1 | Out-Null }
                        $infs = @(Get-ChildItem $extDir -Recurse -Filter "*.inf" -ErrorAction SilentlyContinue)
                        if ($infs.Count -gt 0) {
                            foreach ($inf in $infs) {
                                $got = Install-InfDriver $inf.FullName $drvHint
                                if ($got) { $installedDrv = $got; break }
                            }
                        } else {
                            Add-ExecLog "Executando instalador oficial como Administrador..."
                            $beforeE = @(Get-PrinterDriver -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name)
                            $ep = Start-Process -FilePath $drvValue -PassThru
                            $ep.WaitForExit()
                            $afterE = @(Get-PrinterDriver -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name)
                            $addedE = @($afterE | Where-Object { $beforeE -notcontains $_ })
                            if ($addedE.Count -gt 0) { $installedDrv = $addedE[0] }
                            elseif ($drvHint -and (Get-PrinterDriver -Name $drvHint -ErrorAction SilentlyContinue)) { $installedDrv = $drvHint }
                        }
                    } elseif ($drvSource -eq "INBOX" -and $drvValue) {
                        if (-not (Get-PrinterDriver -Name $drvValue -ErrorAction SilentlyContinue)) { Add-PrinterDriver -Name $drvValue -ErrorAction Stop }
                        $installedDrv = $drvValue
                    }
                } catch {
                    Add-ExecLog "AVISO: Falha no driver principal ($($_.Exception.Message))."
                }

                if (-not $installedDrv) {
                    $installedDrv = Get-SafeInboxDriverCore $connMode
                    Add-ExecLog "FALLBACK AUTOMATICO (Dominio): usando '$installedDrv'."
                }

                # 5. Criar a UNICA impressora + validar (fallback na mesma fila se der 0x000007d1/0x00000bbb!) + A4 + Online + Padrao + Teste
                try {
                    Remove-Printer -Name $pName -ErrorAction SilentlyContinue
                    Add-Printer -Name $pName -DriverName $installedDrv -PortName $finalPort -ErrorAction Stop
                    Configure-PrinterReadyForEndUser $pName $false
                    $null = Get-PrintConfiguration -PrinterName $pName -ErrorAction Stop
                } catch {
                    Add-ExecLog "AVISO: '$installedDrv' falhou ($($_.Exception.Message)). Trocando a mesma fila para driver seguro..."
                    $fbDrv = Get-SafeInboxDriverCore $connMode
                    Remove-Printer -Name $pName -ErrorAction SilentlyContinue
                    Add-Printer -Name $pName -DriverName $fbDrv -PortName $finalPort -ErrorAction Stop
                    $installedDrv = $fbDrv
                }

                # Garantir que sobrou APENAS 1 impressora fisica!
                if ($cfg.CleanOldBroken) { Remove-AllDuplicatePhysicalPrinters $pName }
                Restart-Service -Name Spooler -Force -ErrorAction SilentlyContinue
                Start-Sleep -Milliseconds 600
                Configure-PrinterReadyForEndUser $pName $false
                $res.PrinterName = $pName

                $res.Success = $true
                $res.Summary = "Impressora '$pName' instalada e PRONTA PARA USO FINAL (unica fila limpa)! Driver: $installedDrv | Porta: $finalPort"
            }

            "RunSfcDism" {
                $cmdStr = "/k title Reparo do Windows (DISM + SFC) & echo === [1/2] DISM /Online /Cleanup-Image /RestoreHealth === & DISM /Online /Cleanup-Image /RestoreHealth & echo. & echo === [2/2] sfc /scannow === & sfc /scannow & echo. & echo === CONCLUIDO! ==="
                Start-Process -FilePath "cmd.exe" -ArgumentList $cmdStr
                $res.Success = $true
                $res.Summary = "CMD elevado aberto rodando DISM + SFC /scannow."
            }

            "RunDriverInstaller" {
                if ($cfg -and $cfg.InstallerPath -and (Test-Path $cfg.InstallerPath)) {
                    Restart-Service -Name Spooler -Force -ErrorAction SilentlyContinue
                    if ($cfg.InstallerPath -match "\.inf$") {
                        $out = (pnputil.exe /add-driver "$($cfg.InstallerPath)" /install 2>&1 | Out-String).Trim()
                        Add-ExecLog "pnputil => $out"
                        $res.Summary = "Driver INF adicionado via pnputil."
                    } else {
                        Start-Process -FilePath $cfg.InstallerPath
                        $res.Summary = "Instalador iniciado como Administrador."
                    }
                    $res.Success = $true
                }
            }
        }
    } catch {
        $res.Success = $false
        $res.Summary = "Erro na execucao elevada: $($_.Exception.Message)"
        Add-ExecLog "ERRO: $($_.Exception.ToString())"
    }

    $res.LogText = ($log -join "`r`n")
    if ($ResultFile) { try { $res | ConvertTo-Json -Depth 5 | Set-Content -Path $ResultFile -Encoding UTF8 } catch {} }
    exit 0
}

# ==============================================================================
# INTERFACE GRAFICA WINFORMS (100% RESPONSIVA PARA QUALQUER MONITOR!)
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

$script:IsDomain = $false
$script:DomainName = "WORKGROUP"
try {
    $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
    if ($cs) { $script:IsDomain = [bool]$cs.PartOfDomain; if ($cs.Domain) { $script:DomainName = [string]$cs.Domain } }
} catch {}

$script:LastAudit = $null
$script:SearchDriverItems = @()
$script:TargetChoices = New-Object System.Collections.ArrayList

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

function Search-MicrosoftUpdateCatalog([string]$Query, [int]$MaxResults = 10) {
    $list = New-Object System.Collections.ArrayList
    if ([string]::IsNullOrWhiteSpace($Query)) { return $list }
    try {
        $qEnc = [Uri]::EscapeDataString($Query.Trim())
        $reqP = @{ Uri = "https://www.catalog.update.microsoft.com/Search.aspx?q=$qEnc"; UseBasicParsing = $true; TimeoutSec = 10 }
        if ($CapturedProxyEnable -eq "1" -and $CapturedProxyServer) {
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
                Source = "MS_CATALOG_GUID"; SourceLbl = "Microsoft Catalog (Web)"
                DomainSafe = ($title -match "Universal|PCL|Class|V4|64")
                CompatLbl = $(if ($title -match "Universal|PCL|Class|V4") { "DOMINIO OK (WHQL)" } else { "WHQL" })
                Name = $title; Type = "CAB"; Value = $guid; Hint = $title
            })
            if ($list.Count -ge $MaxResults) { break }
        }
    } catch {}
    return $list
}

function Search-UniversalDrivers([string]$ModelQuery, [scriptblock]$OnStatus) {
    $results = New-Object System.Collections.ArrayList
    $qClean = if ($ModelQuery) { $ModelQuery.Trim() } else { "" }

    if ($OnStatus) { & $OnStatus "Pesquisando drivers no Pendrive..." }
    $drvRoot = Join-Path $PendriveDir "Drivers"
    if (Test-Path $drvRoot) {
        $files = @(Get-ChildItem $drvRoot -Recurse -File -Include *.inf,*.exe,*.cab,*.zip -ErrorAction SilentlyContinue)
        foreach ($f in $files) {
            $rel = $f.FullName.Substring($drvRoot.Length).TrimStart('\')
            $domSafe = ($rel -match "Dominio|PCL6|Universal|UPD|V4" -or $rel -notmatch "Padrao_Workgroup|_STD_")
            $srcType = switch -Regex ($f.Extension.ToLower()) { "\.inf$"{"LOCAL_INF"} "\.cab$"{"LOCAL_CAB"} "\.zip$"{"LOCAL_ZIP"} default{"LOCAL_EXE"} }
            [void]$results.Add([PSCustomObject]@{
                Source = $srcType; SourceLbl = "Pendrive (Offline)"; DomainSafe = $domSafe
                CompatLbl = $(if ($domSafe) { "DOMINIO OK" } else { "SO WORKGROUP (V3)" })
                Name = $rel; Type = $f.Extension.ToUpper().TrimStart('.'); Value = $f.FullName; Hint = ""
            })
        }
    }

    if ($OnStatus) { & $OnStatus "Consultando catalogo universal..." }
    foreach ($ce in (Get-CatalogEntries)) {
        if ($ce.type -eq "INBOX") { continue }
        $pat = if ($ce.modelPattern) { $ce.modelPattern } else { ".*" }
        if ([string]::IsNullOrWhiteSpace($qClean) -or ($qClean -match $pat) -or ($ce.brand -and $qClean -match [regex]::Escape($ce.brand))) {
            if ($ce.type -eq "CATALOG_QUERY" -and $ce.catalogQuery) {
                foreach ($it in (Search-MicrosoftUpdateCatalog $ce.catalogQuery 3)) { [void]$results.Add($it) }
            } elseif ($ce.url) {
                [void]$results.Add([PSCustomObject]@{
                    Source = "WEB_URL"; SourceLbl = "Web (Download Direto)"; DomainSafe = [bool]$ce.domainSafe
                    CompatLbl = $(if ($ce.domainSafe) { "RECOMENDADO DOMINIO" } else { "SO WORKGROUP (V3)" })
                    Name = $ce.name; Type = $ce.type; Value = $ce.url; Hint = [string]$ce.driverNameHint
                })
            }
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($qClean)) {
        if ($OnStatus) { & $OnStatus "Pesquisando '$qClean' no Microsoft Update Catalog..." }
        foreach ($mh in (Search-MicrosoftUpdateCatalog $qClean 8)) { [void]$results.Add($mh) }
    }

    [void]$results.Add([PSCustomObject]@{ Source="INBOX"; SourceLbl="Windows Nativo"; DomainSafe=$true; CompatLbl="DOMINIO OK (100%)"; Name="Microsoft PCL6 Class Driver (Universal USB / TCP-IP 9100)"; Type="INBOX"; Value="Microsoft PCL6 Class Driver"; Hint="Microsoft PCL6 Class Driver" })
    [void]$results.Add([PSCustomObject]@{ Source="INBOX"; SourceLbl="Windows Nativo"; DomainSafe=$true; CompatLbl="DOMINIO + WPP OK"; Name="Microsoft IPP Class Driver (Universal Rede IPP 631)"; Type="INBOX"; Value="Microsoft IPP Class Driver"; Hint="Microsoft IPP Class Driver" })
    [void]$results.Add([PSCustomObject]@{ Source="INBOX"; SourceLbl="Windows Nativo"; DomainSafe=$true; CompatLbl="DOMINIO OK"; Name="Microsoft PS Class Driver (Universal PostScript)"; Type="INBOX"; Value="Microsoft PS Class Driver"; Hint="Microsoft PS Class Driver" })

    if ($script:IsDomain) { return @($results | Sort-Object @{Expression={$_.DomainSafe}; Descending=$true}) }
    return @($results)
}

# ==============================================================================
# MOTOR DE INSPECAO (MEDIA E COMPLETA) + PLANO AUTOMATICO DE CORRECAO
# ==============================================================================
function Run-PrinterInspection {
    param(
        [ValidateSet("Media", "Completa")] [string]$Level = "Media",
        [scriptblock]$OnProgress, [scriptblock]$OnCheck, [scriptblock]$OnPrinter
    )

    $audit = [ordered]@{
        Level = $Level; Timestamp = (Get-Date).ToString("dd/MM/yyyy HH:mm:ss zzz")
        MachineName = $env:COMPUTERNAME; DomainName = $script:DomainName; IsDomain = $script:IsDomain
        OSCaption = ""; OSBuild = ""; MachineIP = ""; Gateway = ""
        Printers = New-Object System.Collections.ArrayList
        LanPrinters = New-Object System.Collections.ArrayList
        Checks = New-Object System.Collections.ArrayList
        RawLog = New-Object System.Collections.ArrayList
        AutoPlan = [ordered]@{
            FixSharedNet = $false
            FixSetupFlags = $false
            ForceSafeClassDriver = $false
            SummaryList = New-Object System.Collections.ArrayList
        }
        VerdictLevel = "OK"; VerdictTitle = ""; VerdictSummary = ""; SolutionGuide = ""
    }

    function Prog($m) { if ($OnProgress) { & $OnProgress $m }; [System.Windows.Forms.Application]::DoEvents() }
    function Add-Chk($Status, $Cat, $Det, $Fix) {
        $c = [PSCustomObject]@{ Status=$Status; Category=$Cat; Detail=$Det; Fix=$Fix }
        [void]$audit.Checks.Add($c)
        [void]$audit.RawLog.Add("[$Status] $Cat :: $Det" + $(if($Fix){" | Solucao: $Fix"}else{""}))
        if ($OnCheck) { & $OnCheck $c }
        [System.Windows.Forms.Application]::DoEvents()
    }

    Prog "[$Level] Identificando Windows, Dominio, IP e Rede..."
    try { $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue; if($os){ $audit.OSCaption=$os.Caption; $audit.OSBuild="$($os.Version) (Build $($os.BuildNumber))" } } catch {}
    $ips = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" } | Select-Object -ExpandProperty IPAddress)
    $audit.MachineIP = ($ips -join ", ")
    $audit.Gateway = [string](Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1 -ExpandProperty NextHop)
    Add-Chk "INFO" "Ambiente" ("{0} ({1}) | Host: {2} | {3}: {4} | IP: {5}" -f $audit.OSCaption, $audit.OSBuild, $audit.MachineName, $(if($script:IsDomain){"DOMINIO"}else{"WORKGROUP"}), $script:DomainName, $audit.MachineIP) ""

    # Spooler + Permissoes spool\PRINTERS (fix 0x00000bbb)
    Prog "[$Level] Auditando Spooler e fila spool\PRINTERS..."
    $spool = Get-Service -Name Spooler -ErrorAction SilentlyContinue
    $spoolDir = "$env:SystemRoot\System32\spool\PRINTERS"
    $spoolFiles = @(Get-ChildItem $spoolDir -Force -ErrorAction SilentlyContinue)
    if (-not $spool -or $spool.Status -ne "Running") {
        Add-Chk "ERRO" "Spooler de Impressao" ("Servico Spooler esta $($spool.Status).") "Sera iniciado automaticamente."
        [void]$audit.AutoPlan.SummaryList.Add("Reiniciar Spooler e restaurar permissoes spool\PRINTERS (fix 0x00000bbb)")
    } elseif ($spoolFiles.Count -gt 0) {
        Add-Chk "AVISO" "Fila Travada (spool\PRINTERS)" ("$($spoolFiles.Count) arquivo(s) travado(s) em spool\PRINTERS.") "Sera limpa automaticamente."
        [void]$audit.AutoPlan.SummaryList.Add("Limpar fila travada e restaurar ACL spool\PRINTERS")
    } else {
        Add-Chk "OK" "Spooler de Impressao" "Spooler ativo e pasta spool\PRINTERS limpa." ""
    }

    # Impressoras instaladas (detectando duplicadas, WSD, incompletas, offline)
    Prog "[$Level] Identificando todas as impressoras, portas e IPs..."
    $portsMap = @{}
    Get-PrinterPort -ErrorAction SilentlyContinue | ForEach-Object { $portsMap[$_.Name] = $_ }
    $printers = @(Get-Printer -ErrorAction SilentlyContinue)
    $netTargets = @()
    $physCount = 0; $wsdCount = 0; $brokenCount = 0; $snmpCount = 0; $sharedCount = 0

    foreach ($pr in $printers) {
        $isVirt = Is-VirtualPrinterName $pr.Name $pr.PortName
        if (-not $isVirt) { $physCount++ }
        $pObj = $portsMap[$pr.PortName]
        $ip = Resolve-PrinterIpSmart -PortObj $pObj -PortName $pr.PortName -PrinterName $pr.Name -PumpUI

        $connType = "Outro"
        if ($isVirt) { $connType = "Virtual / Sistema" }
        elseif ($pr.PortName -match "^USB\d+") { $connType = "USB" }
        elseif ($pr.PortName -match "^WSD-") { $connType = "Rede (WSD - Instavel)"; $wsdCount++ }
        elseif ($pr.Name -match "^\\\\" -or $pr.PortName -match "^\\\\") { $connType = "Compartilhada (SMB)"; $sharedCount++ }
        elseif ($ip) { $connType = "Rede (TCP/IP)" }

        $snmpOn = $false
        if ($connType -eq "Rede (TCP/IP)") {
            $rp = "HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors\Standard TCP/IP Port\Ports\$($pr.PortName)"
            if ((Test-Path $rp) -and ((Get-ItemProperty $rp -ErrorAction SilentlyContinue)."SNMP Enabled" -eq 1)) { $snmpOn = $true; $snmpCount++ }
        }

        $statusTxt = [string]$pr.PrinterStatus
        if ([string]::IsNullOrWhiteSpace($pr.DriverName)) { $statusTxt = "INSTALACAO INCOMPLETA"; $brokenCount++ }
        $wmiP = Get-CimInstance Win32_Printer -Filter ("Name='" + ($pr.Name -replace "'","''") + "'") -ErrorAction SilentlyContinue
        if ($wmiP -and $wmiP.WorkOffline) { $statusTxt = "OFFLINE"; $brokenCount++ }
        elseif ($statusTxt -match "Offline|Error|NotAvailable") { $brokenCount++ }

        $pItem = [PSCustomObject]@{
            Name=$pr.Name; Driver=$pr.DriverName; ConnType=$connType; Port=$pr.PortName
            IP=$(if($ip){$ip}else{"-"}); Status=$statusTxt; SnmpOn=$snmpOn
            IsEpson=($pr.Name -match "EPSON" -or $pr.DriverName -match "EPSON"); NetTest="-"
        }
        [void]$audit.Printers.Add($pItem)
        if ($OnPrinter) { & $OnPrinter $pItem }

        if ($ip -match "^\d+\.\d+\.\d+\.\d+$") {
            $netTargets += @{ Key="$ip|9100"; Host=$ip; Port=9100 }
            $netTargets += @{ Key="$ip|631";  Host=$ip; Port=631 }
            $netTargets += @{ Key="$ip|80";   Host=$ip; Port=80 }
        }
    }

    if ($netTargets.Count -gt 0) {
        Prog "[$Level] Testando portas 9100/631/80 das impressoras de rede..."
        $netRes = Test-TcpMultiCore -Targets $netTargets -TimeoutMs 1300 -PumpUI
        foreach ($pi in $audit.Printers) {
            if ($pi.IP -match "^\d+\.\d+\.\d+\.\d+$") {
                $r91 = $netRes["$($pi.IP)|9100"]; $r63 = $netRes["$($pi.IP)|631"]; $r80 = $netRes["$($pi.IP)|80"]
                $pi.NetTest = "9100=$r91 | 631=$r63 | 80=$r80"
                if (-not $r91 -and -not $r63) { Add-Chk "ERRO" "Rede ($($pi.Name))" "IP $($pi.IP) sem resposta ($($pi.NetTest))." "Verifique cabo/energia/IP da impressora." }
                else { Add-Chk "OK" "Rede ($($pi.Name))" "IP $($pi.IP) respondendo ($($pi.NetTest))." "" }
            }
        }
    }

    if ($physCount -gt 1) {
        Add-Chk "ERRO" "Impressoras Duplicadas ($physCount filas)" "Existem $physCount filas fisicas (copias/WSD/teste) gerando conflito e erro 0x00000bbb." "Sera consolidado automaticamente em APENAS 1 impressora limpa."
        [void]$audit.AutoPlan.SummaryList.Add("Remover $physCount filas duplicadas/quebradas e deixar APENAS 1 impressora limpa")
    }
    if ($wsdCount -gt 0) {
        Add-Chk "ERRO" "Porta WSD Instavel ($wsdCount fila)" "Porta WSD e a principal causa do erro 0x00000bbb e Offline no Windows 11." "Sera convertida automaticamente para TCP/IP fixo (porta 9100, SNMP=0) ou USB."
        [void]$audit.AutoPlan.SummaryList.Add("Converter porta WSD para Standard TCP/IP (descobrindo IP automaticamente)")
    }
    if ($brokenCount -gt 0) {
        Add-Chk "ERRO" "Fila Quebrada / Offline ($brokenCount)" "Ha fila em 'Instalacao incompleta' ou 'Offline'." "Sera recriada limpa, A4, Online e Padrao."
        $audit.AutoPlan.ForceSafeClassDriver = $script:IsDomain
    }
    if ($snmpCount -gt 0) {
        Add-Chk "AVISO" "SNMP Ativo em Porta TCP/IP" "$snmpCount porta(s) com SNMP ativo (causa falso Offline)." "Sera desativado automaticamente."
        [void]$audit.AutoPlan.SummaryList.Add("Desativar SNMP Status em portas TCP/IP")
    }
    if ($sharedCount -gt 0) { $audit.AutoPlan.FixSharedNet = $true }

    # WPP + Ready Print + PostSPUpgrade + winprint
    Prog "[$Level] Auditando WPP, Ready Print, PostSPUpgrade (0x000007d1) e winprint..."
    $wppKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\WPP"
    $wppM = if(Test-Path $wppKey){ (Get-ItemProperty $wppKey -ErrorAction SilentlyContinue).WindowsProtectedPrintMode } else { $null }
    if ($wppM -eq 1) {
        Add-Chk "ERRO" "Windows Protected Print (WPP)" "ATIVO — bloqueia drivers V3 gerando erro 0x000007d1." "Sera desativado automaticamente."
        [void]$audit.AutoPlan.SummaryList.Add("Desativar Windows Protected Print (WPP)")
    } else { Add-Chk "OK" "Windows Protected Print (WPP)" "Desativado." "" }

    $legDef = (Get-ItemProperty "HKCU:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows" -Name "LegacyDefaultPrinterMode" -ErrorAction SilentlyContinue).LegacyDefaultPrinterMode
    if ($legDef -ne 1) { Add-Chk "AVISO" "Ready Print / Padrao Automatico" "Windows pode trocar impressora padrao sozinho." "Sera desativado automaticamente." }
    else { Add-Chk "OK" "Gerenciamento de Padrao" "Desativado (LegacyDefaultPrinterMode=1)." "" }

    if (Test-Path "HKLM:\SYSTEM\CurrentControlSet\Control\Print\PostSPUpgrade") {
        Add-Chk "ERRO" "PostSPUpgrade (0x000007d1)" "Chave residual encontrada — causa erro 0x000007d1!" "Sera removida automaticamente."
        [void]$audit.AutoPlan.SummaryList.Add("Remover chave PostSPUpgrade (0x000007d1)")
    } else { Add-Chk "OK" "PostSPUpgrade (0x000007d1)" "Ausente." "" }

    $wpKey = "HKLM:\SYSTEM\CurrentControlSet\Control\Print\Environments\Windows x64\Print Processors\winprint"
    $wpOk = (Test-Path $wpKey) -and ((Get-ItemProperty $wpKey -ErrorAction SilentlyContinue).Driver -eq "winprint.dll") -and (Test-Path "$env:SystemRoot\System32\spool\prtprocs\x64\winprint.dll")
    if (-not $wpOk) { Add-Chk "ERRO" "Print Processor (winprint)" "Corrompido/ausente (causa 0x000007d1 e 0x00000bbb)." "Sera restaurado automaticamente." }
    else { Add-Chk "OK" "Print Processor (winprint)" "Integro." "" }

    # USB PnP + PrintService/Admin + Setup/OOBE
    Prog "[$Level] Auditando USB PnP, PrintService/Admin e Setup/OOBE..."
    $pnpErr = @(Get-PnpDevice -ErrorAction SilentlyContinue | Where-Object { $_.Class -match "^Printer$|^PrintQueue$" -and $_.Status -match "Error|Degraded" })
    if ($pnpErr.Count -gt 0) {
        Add-Chk "ERRO" "Dispositivos USB / Filas PnP" ("$($pnpErr.Count) dispositivo(s) com erro: " + (($pnpErr | ForEach-Object { $_.FriendlyName }) -join "; ")) "Sera limpo e consolidado."
    } else { Add-Chk "OK" "Dispositivos USB / Filas PnP" "Sem dispositivos com erro critico." "" }

    try {
        $evts = @(Get-WinEvent -LogName "Microsoft-Windows-PrintService/Admin" -MaxEvents $(if($Level -eq "Completa"){25}else{10}) -ErrorAction Stop | Where-Object { $_.LevelDisplayName -match "Erro|Error|Cr" })
        if ($evts.Count -gt 0) {
            $m0 = ($evts[0].Message -replace "\r?\n"," ")
            if ($m0.Length -gt 140) { $m0 = $m0.Substring(0,140) + "..." }
            Add-Chk "ERRO" "Event Viewer (PrintService)" ("$($evts.Count) erro(s). Ultimo (ID $($evts[0].Id)): $m0") "Corrigido pela consolidacao + fix 0x00000bbb/07d1."
            if ($m0 -match "0x0000011b|0x00000709|0x00000bcb|1801|318") { [void]$audit.AutoPlan.SummaryList.Add("Limpar filas invalidas (Erro 1801 / PrintService ID 318)") }
            if ($m0 -match "0x0000011b|0x00000709|0x00000bcb") { $audit.AutoPlan.FixSharedNet = $true }
            foreach ($ev in ($evts | Select-Object -First 6)) { [void]$audit.RawLog.Add("  [PrintService ID $($ev.Id) $($ev.TimeCreated.ToString('dd/MM HH:mm'))] " + ($ev.Message -replace "\r?\n"," ")) }
        } else { Add-Chk "OK" "Event Viewer (PrintService)" "Sem erros recentes." "" }
    } catch { Add-Chk "INFO" "Event Viewer (PrintService)" "Sem erros acessiveis ou requer Admin." "" }

    $badSetup = @()
    foreach ($sv in @("OOBEInProgress","SetupPhase","SetupType","SystemSetupInProgress")) {
        $val = (Get-ItemProperty "HKLM:\SYSTEM\Setup" -Name $sv -ErrorAction SilentlyContinue).$sv
        if ($null -ne $val -and $val -ne 0) { $badSetup += "$sv=$val" }
    }
    if ($badSetup.Count -gt 0) {
        Add-Chk "ERRO" "Setup/OOBE (Boot)" "Flags presas ($($badSetup -join ', '))!" "Sera zerado automaticamente antes de reiniciar."
        $audit.AutoPlan.FixSetupFlags = $true
        [void]$audit.AutoPlan.SummaryList.Add("Zerar flags presas em HKLM\SYSTEM\Setup")
    } else { Add-Chk "OK" "Setup/OOBE (Boot)" "Flags zeradas (seguro reiniciar)." "" }

    # Etapas extras da Inspecao Completa
    if ($Level -eq "Completa") {
        Prog "[Completa] Auditando DriverStore, GPO, HVCI, Proxy, Disco e Rede Local..."
        $pnpRaw = (pnputil.exe /enum-drivers 2>&1 | Out-String)
        $epPacks = @()
        foreach ($blk in ($pnpRaw -split "(\r?\n){2,}")) {
            if ($blk -match "EPSON|Seiko Epson|e1wf" -and $blk -match "(oem\d+\.inf)") { $epPacks += $Matches[1] }
        }
        Add-Chk "INFO" "DriverStore (INF)" ("Pacotes Epson encontrados: " + $(if($epPacks.Count -gt 0){$epPacks -join ", "}else{"Nenhum"})) ""

        $devRest = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions"
        if (Test-Path $devRest) {
            Add-Chk "ERRO" "GPO DeviceInstall\Restrictions" "Politica de dominio restringindo instalacao de drivers detectada!" "Revisar GPO com TI; usar fallback Class Driver."
        } else { Add-Chk "OK" "GPO Restricao de Drivers" "Sem bloqueio em DeviceInstall\Restrictions." "" }

        $hvci = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity" -Name "Enabled" -ErrorAction SilentlyContinue).Enabled
        if ($hvci -eq 1) { Add-Chk "AVISO" "HVCI (Core Isolation)" "Ativo — pode rejeitar drivers V3 antigos." "Usar PCL6/V4 ou Microsoft Class Driver." }
        else { Add-Chk "OK" "HVCI (Core Isolation)" "Desativado." "" }

        $cFree = [Math]::Round((Get-PSDrive C).Free / 1GB, 1)
        Add-Chk $(if($cFree -lt 3){"ERRO"}else{"OK"}) "Espaco em C:\" "$cFree GB livres." $(if($cFree -lt 3){"Liberar espaco em C:\."}else{""})

        $lanFound = Scan-LanPrintersCore -OnProgress { param($m) Prog $m } -PumpUI
        foreach ($lf in $lanFound) { [void]$audit.LanPrinters.Add($lf) }
        if ($lanFound.Count -gt 0) {
            Add-Chk "INFO" "Impressoras na Rede (9100)" (($lanFound | ForEach-Object { "$($_.IP) ($($_.Model))" }) -join " | ") "IP pronto para porta Standard TCP/IP."
        } else { Add-Chk "INFO" "Impressoras na Rede (9100)" "Nenhuma impressora adicional encontrada na sub-rede." "" }
    }

    # Sempre garantir plano automatico claro
    if ($audit.AutoPlan.SummaryList.Count -eq 0) {
        [void]$audit.AutoPlan.SummaryList.Add("Reparar Spooler + permissoes spool\PRINTERS (fix 0x00000bbb) + WPP + PrintProcessor winprint/RAW")
        [void]$audit.AutoPlan.SummaryList.Add("Garantir APENAS 1 impressora limpa (A4, Online, Padrao) + Pagina de Teste")
    } else {
        [void]$audit.AutoPlan.SummaryList.Add("Restaurar permissoes spool\PRINTERS + PrintProcessor winprint/RAW (fix 0x00000bbb)")
        [void]$audit.AutoPlan.SummaryList.Add("Deixar APENAS 1 impressora limpa (A4, Online, Padrao) + Pagina de Teste")
    }

    $errN = @($audit.Checks | Where-Object { $_.Status -eq "ERRO" }).Count
    $wrnN = @($audit.Checks | Where-Object { $_.Status -eq "AVISO" }).Count
    if ($errN -gt 0) {
        $audit.VerdictLevel = "ERROR"
        $audit.VerdictTitle = "$errN ERRO(S) E $wrnN AVISO(S) — Correcao automatica ja preparada!"
        $audit.VerdictSummary = "Basta clicar no botao verde 'CORRIGIR AUTOMATICAMENTE' abaixo (nao precisa marcar nada — o programa ja selecionou tudo que precisa!)."
    } elseif ($wrnN -gt 0) {
        $audit.VerdictLevel = "WARN"
        $audit.VerdictTitle = "$wrnN PONTO(S) DE ATENCAO — Correcao automatica pronta"
        $audit.VerdictSummary = "Clique em 'CORRIGIR AUTOMATICAMENTE' para aplicar ajustes preventivos e manter 1 impressora limpa."
    } else {
        $audit.VerdictLevel = "OK"
        $audit.VerdictTitle = "SISTEMA DE IMPRESSAO SAUDAVEL"
        $audit.VerdictSummary = "Nenhum erro critico encontrado. Se ainda quiser consolidar ou testar impressao, clique em 'CORRIGIR AUTOMATICAMENTE'."
    }

    $g = New-Object System.Collections.ArrayList
    [void]$g.Add("=== RELATORIO ($Level) - $($audit.Timestamp) ===")
    [void]$g.Add("Maquina: $($audit.MachineName) | Ambiente: $(if($script:IsDomain){"DOMINIO ($($script:DomainName))"}else{"WORKGROUP"}) | IP: $($audit.MachineIP)")
    [void]$g.Add("")
    [void]$g.Add("ACOES SELECIONADAS AUTOMATICAMENTE PELO PROGRAMA:")
    $idx = 1
    foreach ($s in ($audit.AutoPlan.SummaryList | Select-Object -Unique)) { [void]$g.Add("  $idx. $s"); $idx++ }
    [void]$g.Add("")
    [void]$g.Add("PROBLEMAS DETECTADOS:")
    foreach ($c in ($audit.Checks | Where-Object { $_.Status -match "ERRO|AVISO" })) {
        [void]$g.Add("  [$($c.Status)] $($c.Category): $($c.Detail)")
        if ($c.Fix) { [void]$g.Add("     -> $($c.Fix)") }
    }
    $audit.SolutionGuide = ($g -join "`r`n")
    Prog "Inspecao $Level concluida ($errN erro(s), $wrnN aviso(s))."
    $script:LastAudit = $audit
    return $audit
}

# ==============================================================================
# CONSTRUCAO DA JANELA 100% RESPONSIVA (SEM CORTAR EM 1366x768 / 1280x720 / 125% DPI)
# ==============================================================================
$wa = [System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea
$initW = [Math]::Min(1060, [Math]::Max(860, $wa.Width - 16))
$initH = [Math]::Min(740,  [Math]::Max(560, $wa.Height - 16))

$form = New-Object System.Windows.Forms.Form
$form.Text = "Printer Doctor Universal v1.1.1 — Auditoria e Correcao Automatica (Pendrive)"
$form.Size = New-Object System.Drawing.Size($initW, $initH)
$form.MinimumSize = New-Object System.Drawing.Size(800, 520)
$form.StartPosition = "CenterScreen"
if ($wa.Width -le 1280 -or $wa.Height -le 740) { $form.WindowState = "Maximized" }
$form.BackColor = [System.Drawing.Color]::FromArgb(245, 247, 250)
$form.Font = New-Object System.Drawing.Font("Segoe UI", 8.8)

function New-Btn($text, $w, $h, $bg, $fg) {
    $b = New-Object System.Windows.Forms.Button
    $b.Text = $text
    $b.Size = New-Object System.Drawing.Size($w, $h)
    $b.Margin = New-Object System.Windows.Forms.Padding(3, 4, 3, 4)
    $b.FlatStyle = "Flat"; $b.FlatAppearance.BorderSize = 0
    $b.BackColor = $bg; $b.ForeColor = $fg
    $b.Font = New-Object System.Drawing.Font("Segoe UI Semibold", 8.6)
    $b.Cursor = [System.Windows.Forms.Cursors]::Hand
    return $b
}

# 1. Header responsivo (TableLayoutPanel 2 colunas: esquerda titulo, direita badges)
$pnlHead = New-Object System.Windows.Forms.TableLayoutPanel
$pnlHead.Dock = "Top"; $pnlHead.Height = 54
$pnlHead.BackColor = [System.Drawing.Color]::FromArgb(15, 23, 42)
$pnlHead.ColumnCount = 2; $pnlHead.RowCount = 1
[void]$pnlHead.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 100)))
[void]$pnlHead.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::AutoSize)))
$form.Controls.Add($pnlHead)

$pnlHeadLeft = New-Object System.Windows.Forms.Panel
$pnlHeadLeft.Dock = "Fill"
$lblH1 = New-Object System.Windows.Forms.Label
$lblH1.Text = "Printer Doctor Universal v1.1.1  |  Todas as Marcas (USB / Rede / Dominio)"
$lblH1.ForeColor = [System.Drawing.Color]::White
$lblH1.Font = New-Object System.Drawing.Font("Segoe UI Semibold", 11.5)
$lblH1.Location = New-Object System.Drawing.Point(12, 6); $lblH1.AutoSize = $true
$lblH2 = New-Object System.Windows.Forms.Label
$lblH2.Text = "PC: $env:COMPUTERNAME  |  Usuario: $TargetUser"
$lblH2.ForeColor = [System.Drawing.Color]::FromArgb(148, 163, 184)
$lblH2.Font = New-Object System.Drawing.Font("Segoe UI", 8.2)
$lblH2.Location = New-Object System.Drawing.Point(13, 30); $lblH2.AutoSize = $true
$pnlHeadLeft.Controls.AddRange(@($lblH1, $lblH2))
$pnlHead.Controls.Add($pnlHeadLeft, 0, 0)

$flowBadges = New-Object System.Windows.Forms.FlowLayoutPanel
$flowBadges.AutoSize = $true; $flowBadges.WrapContents = $false
$flowBadges.Padding = New-Object System.Windows.Forms.Padding(4, 12, 10, 4)

$lblDomBadge = New-Object System.Windows.Forms.Label
$lblDomBadge.Text = if ($script:IsDomain) { " DOMINIO: $($script:DomainName) " } else { " WORKGROUP " }
$lblDomBadge.BackColor = if ($script:IsDomain) { [System.Drawing.Color]::FromArgb(124, 58, 237) } else { [System.Drawing.Color]::FromArgb(71, 85, 105) }
$lblDomBadge.ForeColor = [System.Drawing.Color]::White
$lblDomBadge.Font = New-Object System.Drawing.Font("Segoe UI Semibold", 8.4)
$lblDomBadge.AutoSize = $true; $lblDomBadge.Padding = New-Object System.Windows.Forms.Padding(6, 4, 6, 4)

$lblAdminBadge = New-Object System.Windows.Forms.Label
$lblAdminBadge.Text = if ($IsAdmin) { " ADMINISTRADOR " } else { " USUARIO COMUM " }
$lblAdminBadge.BackColor = if ($IsAdmin) { [System.Drawing.Color]::FromArgb(22, 163, 74) } else { [System.Drawing.Color]::FromArgb(217, 119, 6) }
$lblAdminBadge.ForeColor = [System.Drawing.Color]::White
$lblAdminBadge.Font = New-Object System.Drawing.Font("Segoe UI Semibold", 8.4)
$lblAdminBadge.AutoSize = $true; $lblAdminBadge.Padding = New-Object System.Windows.Forms.Padding(6, 4, 6, 4)

$flowBadges.Controls.AddRange(@($lblDomBadge, $lblAdminBadge))
$pnlHead.Controls.Add($flowBadges, 1, 0)

# 2. Barra superior de acoes com FlowLayoutPanel (quebra linha automaticamente, NUNCA corta!)
$flowTop = New-Object System.Windows.Forms.FlowLayoutPanel
$flowTop.Dock = "Top"; $flowTop.AutoSize = $true; $flowTop.WrapContents = $true
$flowTop.BackColor = [System.Drawing.Color]::FromArgb(226, 232, 240)
$flowTop.Padding = New-Object System.Windows.Forms.Padding(8, 3, 8, 3)
$form.Controls.Add($flowTop)
$flowTop.BringToFront()

$btnMedAudit   = New-Btn "Inspecao MEDIA (Rapida)"    165 30 ([System.Drawing.Color]::FromArgb(37, 99, 235))  ([System.Drawing.Color]::White)
$btnFullAudit  = New-Btn "Inspecao COMPLETA (Tudo)"   170 30 ([System.Drawing.Color]::FromArgb(124, 58, 237)) ([System.Drawing.Color]::White)
$btnElevate    = New-Btn "Login Suporte (Admin/UAC)"  175 30 ([System.Drawing.Color]::FromArgb(217, 119, 6))  ([System.Drawing.Color]::White)
$btnPurgeDrv   = New-Btn "Limpar Drivers Epson"       145 30 ([System.Drawing.Color]::FromArgb(185, 28, 28))  ([System.Drawing.Color]::White)
$btnSaveRep    = New-Btn "Salvar Relatorio"           125 30 ([System.Drawing.Color]::FromArgb(51, 65, 85))   ([System.Drawing.Color]::White)
$btnSfcDism    = New-Btn "SFC + DISM"                  92 30 ([System.Drawing.Color]::FromArgb(100, 116, 139)) ([System.Drawing.Color]::White)
if ($IsAdmin) { $btnElevate.Text = "Admin Ativo"; $btnElevate.Enabled = $false; $btnElevate.BackColor = [System.Drawing.Color]::FromArgb(22, 163, 74) }
$flowTop.Controls.AddRange(@($btnMedAudit, $btnFullAudit, $btnElevate, $btnPurgeDrv, $btnSaveRep, $btnSfcDism))

# 3. Banner de Veredito responsivo
$pnlVerdict = New-Object System.Windows.Forms.Panel
$pnlVerdict.Dock = "Top"; $pnlVerdict.Height = 56
$pnlVerdict.BackColor = [System.Drawing.Color]::FromArgb(219, 234, 254)
$form.Controls.Add($pnlVerdict)
$pnlVerdict.BringToFront()

$lblVTitle = New-Object System.Windows.Forms.Label
$lblVTitle.Text = "Iniciando Inspecao Media..."
$lblVTitle.Font = New-Object System.Drawing.Font("Segoe UI Semibold", 10.5)
$lblVTitle.ForeColor = [System.Drawing.Color]::FromArgb(30, 64, 175)
$lblVTitle.Dock = "Top"; $lblVTitle.Height = 24; $lblVTitle.Padding = New-Object System.Windows.Forms.Padding(12, 4, 12, 0)
$lblVDesc = New-Object System.Windows.Forms.Label
$lblVDesc.Text = "Aguarde alguns segundos — o programa ira selecionar todas as correcoes necessarias automaticamente."
$lblVDesc.Font = New-Object System.Drawing.Font("Segoe UI", 8.6)
$lblVDesc.ForeColor = [System.Drawing.Color]::FromArgb(30, 58, 138)
$lblVDesc.Dock = "Fill"; $lblVDesc.Padding = New-Object System.Windows.Forms.Padding(12, 2, 12, 4)
$pnlVerdict.Controls.Add($lblVDesc); $pnlVerdict.Controls.Add($lblVTitle)

# 4. Rodape de Correcao Automatica (1 Clique! Sem checkboxes confusos!)
$pnlBottom = New-Object System.Windows.Forms.TableLayoutPanel
$pnlBottom.Dock = "Bottom"; $pnlBottom.Height = 68
$pnlBottom.BackColor = [System.Drawing.Color]::FromArgb(236, 240, 246)
$pnlBottom.Padding = New-Object System.Windows.Forms.Padding(10, 6, 10, 6)
$pnlBottom.ColumnCount = 2; $pnlBottom.RowCount = 1
[void]$pnlBottom.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 100)))
[void]$pnlBottom.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::AutoSize)))
$form.Controls.Add($pnlBottom)

$lblAutoPlan = New-Object System.Windows.Forms.Label
$lblAutoPlan.Dock = "Fill"
$lblAutoPlan.Font = New-Object System.Drawing.Font("Segoe UI", 8.5)
$lblAutoPlan.ForeColor = [System.Drawing.Color]::FromArgb(30, 41, 59)
$lblAutoPlan.Text = "Plano automatico: aguardando fim da inspecao..."
$pnlBottom.Controls.Add($lblAutoPlan, 0, 0)

$flowBotBtns = New-Object System.Windows.Forms.FlowLayoutPanel
$flowBotBtns.AutoSize = $true; $flowBotBtns.WrapContents = $false
$btnAutoFix = New-Btn "CORRIGIR AUTOMATICAMENTE (1 Impressora Pronta)" 340 42 ([System.Drawing.Color]::FromArgb(22, 163, 74)) ([System.Drawing.Color]::White)
$btnAutoFix.Font = New-Object System.Drawing.Font("Segoe UI Semibold", 9.6)
$btnCopyRep = New-Btn "Copiar Relatorio" 125 42 ([System.Drawing.Color]::FromArgb(30, 64, 175)) ([System.Drawing.Color]::White)
$flowBotBtns.Controls.AddRange(@($btnAutoFix, $btnCopyRep))
$pnlBottom.Controls.Add($flowBotBtns, 1, 0)

# Status Strip
$statusStrip = New-Object System.Windows.Forms.StatusStrip
$lblStatus = New-Object System.Windows.Forms.ToolStripStatusLabel
$lblStatus.Text = "Pronto."
[void]$statusStrip.Items.Add($lblStatus)
$form.Controls.Add($statusStrip)

# 5. Abas centrais
$tabs = New-Object System.Windows.Forms.TabControl
$tabs.Dock = "Fill"
$form.Controls.Add($tabs)
$tabs.BringToFront()

$tabReport  = New-Object System.Windows.Forms.TabPage; $tabReport.Text  = "1. Impressoras e Erros"
$tabGuide   = New-Object System.Windows.Forms.TabPage; $tabGuide.Text   = "2. Relatorio e Plano Auto"
$tabConsole = New-Object System.Windows.Forms.TabPage; $tabConsole.Text = "3. Console PowerShell/CMD"
$tabInstall = New-Object System.Windows.Forms.TabPage; $tabInstall.Text = "4. Instalar / Baixar Driver (Todas as Marcas)"
$tabs.TabPages.AddRange(@($tabReport, $tabGuide, $tabConsole, $tabInstall))

# Tab 1: Split Impressoras + Erros
$split1 = New-Object System.Windows.Forms.SplitContainer
$split1.Dock = "Fill"; $split1.Orientation = "Horizontal"
$tabReport.Controls.Add($split1)

$lblPrHdr = New-Object System.Windows.Forms.Label
$lblPrHdr.Text = "  IMPRESSORAS IDENTIFICADAS (Destaque azul: Epson | Vermelho: Erro/Offline):"
$lblPrHdr.Dock = "Top"; $lblPrHdr.Height = 20; $lblPrHdr.BackColor = [System.Drawing.Color]::FromArgb(241,245,249); $lblPrHdr.Font = New-Object System.Drawing.Font("Segoe UI Semibold", 8.5)
$lvPrinters = New-Object System.Windows.Forms.ListView
$lvPrinters.Dock = "Fill"; $lvPrinters.View = "Details"; $lvPrinters.FullRowSelect = $true; $lvPrinters.GridLines = $true
[void]$lvPrinters.Columns.Add("Impressora", 210); [void]$lvPrinters.Columns.Add("Driver", 185); [void]$lvPrinters.Columns.Add("Conexao", 130)
[void]$lvPrinters.Columns.Add("Porta", 110); [void]$lvPrinters.Columns.Add("IP", 105); [void]$lvPrinters.Columns.Add("Status", 130); [void]$lvPrinters.Columns.Add("Rede", 120)
$split1.Panel1.Controls.Add($lvPrinters); $split1.Panel1.Controls.Add($lblPrHdr)

$lblErrHdr = New-Object System.Windows.Forms.Label
$lblErrHdr.Text = "  ERROS E VERIFICACOES (Erros no topo):"
$lblErrHdr.Dock = "Top"; $lblErrHdr.Height = 20; $lblErrHdr.BackColor = [System.Drawing.Color]::FromArgb(241,245,249); $lblErrHdr.Font = New-Object System.Drawing.Font("Segoe UI Semibold", 8.5)
$lvChecks = New-Object System.Windows.Forms.ListView
$lvChecks.Dock = "Fill"; $lvChecks.View = "Details"; $lvChecks.FullRowSelect = $true; $lvChecks.GridLines = $true
[void]$lvChecks.Columns.Add("Status", 68); [void]$lvChecks.Columns.Add("Item Auditado", 200); [void]$lvChecks.Columns.Add("Diagnostico", 400); [void]$lvChecks.Columns.Add("Correcao Automatica", 290)
$split1.Panel2.Controls.Add($lvChecks); $split1.Panel2.Controls.Add($lblErrHdr)

# Tab 2 & Tab 3
$txtGuide = New-Object System.Windows.Forms.TextBox
$txtGuide.Dock = "Fill"; $txtGuide.Multiline = $true; $txtGuide.ReadOnly = $true; $txtGuide.ScrollBars = "Vertical"; $txtGuide.Font = New-Object System.Drawing.Font("Consolas", 9.5); $txtGuide.BackColor = [System.Drawing.Color]::White
$tabGuide.Controls.Add($txtGuide)

$txtConsole = New-Object System.Windows.Forms.TextBox
$txtConsole.Dock = "Fill"; $txtConsole.Multiline = $true; $txtConsole.ReadOnly = $true; $txtConsole.ScrollBars = "Both"; $txtConsole.WordWrap = $false
$txtConsole.BackColor = [System.Drawing.Color]::FromArgb(15,23,42); $txtConsole.ForeColor = [System.Drawing.Color]::FromArgb(226,232,240); $txtConsole.Font = New-Object System.Drawing.Font("Consolas", 9)
$tabConsole.Controls.Add($txtConsole)

# Tab 4: Instalador Universal 100% responsivo (FlowLayoutPanel!)
$pnlDomBar = New-Object System.Windows.Forms.Panel
$pnlDomBar.Dock = "Top"; $pnlDomBar.Height = 32
$pnlDomBar.BackColor = if ($script:IsDomain) { [System.Drawing.Color]::FromArgb(243,232,255) } else { [System.Drawing.Color]::FromArgb(224,242,254) }
$lblDomInfo = New-Object System.Windows.Forms.Label
$lblDomInfo.Dock = "Fill"; $lblDomInfo.TextAlign = "MiddleLeft"; $lblDomInfo.Font = New-Object System.Drawing.Font("Segoe UI Semibold", 8.6)
$lblDomInfo.ForeColor = if ($script:IsDomain) { [System.Drawing.Color]::FromArgb(107,33,168) } else { [System.Drawing.Color]::FromArgb(7,89,133) }
$lblDomInfo.Text = if ($script:IsDomain) { "  DOMINIO ($($script:DomainName)): Drivers PCL6 / Universal / Class Driver priorizados automaticamente (evita 0x000007d1 / 0x00000bbb)." } else { "  WORKGROUP: Drivers completos ou universais liberados com fallback automatico." }
$pnlDomBar.Controls.Add($lblDomInfo)
$tabInstall.Controls.Add($pnlDomBar)

$flowIns = New-Object System.Windows.Forms.FlowLayoutPanel
$flowIns.Dock = "Top"; $flowIns.AutoSize = $true; $flowIns.WrapContents = $true
$flowIns.BackColor = [System.Drawing.Color]::White; $flowIns.Padding = New-Object System.Windows.Forms.Padding(8, 6, 8, 6)
$tabInstall.Controls.Add($flowIns); $flowIns.BringToFront()

function New-FieldBox($lblTxt, $ctrl, $w) {
    $p = New-Object System.Windows.Forms.Panel; $p.Size = New-Object System.Drawing.Size($w, 44); $p.Margin = New-Object System.Windows.Forms.Padding(4, 2, 4, 2)
    $l = New-Object System.Windows.Forms.Label; $l.Text = $lblTxt; $l.Location = New-Object System.Drawing.Point(0, 0); $l.AutoSize = $true; $l.Font = New-Object System.Drawing.Font("Segoe UI Semibold", 8.2)
    $ctrl.Location = New-Object System.Drawing.Point(0, 18); $ctrl.Width = $w
    $p.Controls.AddRange(@($l, $ctrl)); return $p
}

$cmbDetected   = New-Object System.Windows.Forms.ComboBox; $cmbDetected.DropDownStyle = "DropDownList"
$txtModelSearch= New-Object System.Windows.Forms.TextBox
$txtFinalName  = New-Object System.Windows.Forms.TextBox; $txtFinalName.Text = "Impressora Principal"
$cmbConnMode   = New-Object System.Windows.Forms.ComboBox; $cmbConnMode.DropDownStyle = "DropDownList"; [void]$cmbConnMode.Items.AddRange(@("USB","Rede TCP/IP (9100)","Rede IPP (631)")); $cmbConnMode.SelectedIndex = 0
$txtPortOrIp   = New-Object System.Windows.Forms.TextBox; $txtPortOrIp.Text = "USB001"

$btnRefreshTargets = New-Btn "Detectar USB / Rede"    140 28 ([System.Drawing.Color]::FromArgb(51,65,85))   ([System.Drawing.Color]::White)
$btnWebSearch      = New-Btn "Pesquisar Web + Pendrive" 165 28 ([System.Drawing.Color]::FromArgb(37,99,235)) ([System.Drawing.Color]::White)
$btnCacheOnly      = New-Btn "Baixar p/ Pendrive"       135 28 ([System.Drawing.Color]::FromArgb(15,118,110)) ([System.Drawing.Color]::White)
$btnOpenVendor     = New-Btn "Site Oficial"             105 28 ([System.Drawing.Color]::FromArgb(100,116,139)) ([System.Drawing.Color]::White)
$btnBrowseUsb      = New-Btn "Abrir .EXE/.INF Local"    145 28 ([System.Drawing.Color]::FromArgb(71,85,105))   ([System.Drawing.Color]::White)

$flowIns.Controls.Add((New-FieldBox "Impressora Detectada:" $cmbDetected 260))
$flowIns.Controls.Add((New-FieldBox "Marca/Modelo (Busca Web):" $txtModelSearch 190))
$flowIns.Controls.Add((New-FieldBox "Nome Final:" $txtFinalName 175))
$flowIns.Controls.Add((New-FieldBox "Conexao:" $cmbConnMode 135))
$flowIns.Controls.Add((New-FieldBox "Porta USB ou IP:" $txtPortOrIp 125))
$flowIns.Controls.AddRange(@($btnRefreshTargets, $btnWebSearch, $btnCacheOnly, $btnOpenVendor, $btnBrowseUsb))

$flowProvFoot = New-Object System.Windows.Forms.FlowLayoutPanel
$flowProvFoot.Dock = "Bottom"; $flowProvFoot.AutoSize = $true; $flowProvFoot.WrapContents = $true
$flowProvFoot.BackColor = [System.Drawing.Color]::FromArgb(241,245,249); $flowProvFoot.Padding = New-Object System.Windows.Forms.Padding(8, 6, 8, 6)
$tabInstall.Controls.Add($flowProvFoot)

$btnProvision = New-Btn "INSTALAR E DEIXAR 1 IMPRESSORA PRONTA (A4 + Padrao + Teste)" 430 36 ([System.Drawing.Color]::FromArgb(22,163,74)) ([System.Drawing.Color]::White)
$btnProvision.Font = New-Object System.Drawing.Font("Segoe UI Semibold", 9.4)
$lblProvNote = New-Object System.Windows.Forms.Label
$lblProvNote.Text = "Remove duplicadas/WSD, corrige 0x00000bbb/07d1, configura A4/Padrao e faz fallback automatico em Dominio."
$lblProvNote.AutoSize = $true; $lblProvNote.Padding = New-Object System.Windows.Forms.Padding(8, 10, 4, 4); $lblProvNote.ForeColor = [System.Drawing.Color]::FromArgb(51,65,85)
$flowProvFoot.Controls.AddRange(@($btnProvision, $lblProvNote))

$lvDrivers = New-Object System.Windows.Forms.ListView
$lvDrivers.Dock = "Fill"; $lvDrivers.View = "Details"; $lvDrivers.FullRowSelect = $true; $lvDrivers.GridLines = $true
[void]$lvDrivers.Columns.Add("Fonte", 150); [void]$lvDrivers.Columns.Add("Dominio", 155); [void]$lvDrivers.Columns.Add("Driver / Pacote", 380); [void]$lvDrivers.Columns.Add("Tipo", 70); [void]$lvDrivers.Columns.Add("Origem / GUID", 165)
$tabInstall.Controls.Add($lvDrivers); $lvDrivers.BringToFront()

# ==============================================================================
# HELPERS DE UI E ESPERA POR LOGIN DE SUPORTE (UAC)
# ==============================================================================
function Set-Verdict($level, $title, $desc) {
    $lblVTitle.Text = $title; $lblVDesc.Text = $desc
    switch ($level) {
        "OK"    { $pnlVerdict.BackColor=[System.Drawing.Color]::FromArgb(220,252,231); $lblVTitle.ForeColor=[System.Drawing.Color]::FromArgb(22,101,52);  $lblVDesc.ForeColor=[System.Drawing.Color]::FromArgb(21,128,61) }
        "WARN"  { $pnlVerdict.BackColor=[System.Drawing.Color]::FromArgb(254,243,199); $lblVTitle.ForeColor=[System.Drawing.Color]::FromArgb(146,64,14);  $lblVDesc.ForeColor=[System.Drawing.Color]::FromArgb(180,83,9) }
        "ERROR" { $pnlVerdict.BackColor=[System.Drawing.Color]::FromArgb(254,226,226); $lblVTitle.ForeColor=[System.Drawing.Color]::FromArgb(153,27,27);  $lblVDesc.ForeColor=[System.Drawing.Color]::FromArgb(185,28,28) }
        default { $pnlVerdict.BackColor=[System.Drawing.Color]::FromArgb(219,234,254); $lblVTitle.ForeColor=[System.Drawing.Color]::FromArgb(30,64,175);  $lblVDesc.ForeColor=[System.Drawing.Color]::FromArgb(30,58,138) }
    }
    $pnlVerdict.Refresh(); [System.Windows.Forms.Application]::DoEvents()
}

function Invoke-ElevatedTaskWithWait([string]$TaskName, [hashtable]$TaskParams, [string]$FriendlyLabel) {
    $id = [Guid]::NewGuid().ToString("N")
    $paramFile  = Join-Path $env:TEMP "epsdoc_in_$id.json"
    $resultFile = Join-Path $env:TEMP "epsdoc_out_$id.json"
    if ($TaskParams) { $TaskParams | ConvertTo-Json -Depth 5 | Set-Content -Path $paramFile -Encoding UTF8 }
    $argStr = "-NoProfile -ExecutionPolicy Bypass -File `"$ScriptPath`" -PendriveDir `"$PendriveDir`" -ElevatedTask `"$TaskName`" -TaskParamsFile `"$paramFile`" -ResultFile `"$resultFile`""

    $prevT = $lblVTitle.Text; $prevD = $lblVDesc.Text
    $prevL = if ($script:LastAudit) { $script:LastAudit.VerdictLevel } else { "INFO" }

    if ($IsAdmin) {
        Set-Verdict "INFO" "Executando '$FriendlyLabel' via PowerShell/CMD (Administrador)..." "Aguarde..."
        $p = Start-Process -FilePath "powershell.exe" -ArgumentList $argStr -WindowStyle Hidden -PassThru
    } else {
        Set-Verdict "INFO" "AGUARDANDO LOGIN DE SUPORTE / PERMISSAO (UAC)..." "Faca login na janela do Windows (UAC). Assim que voce liberar, o programa continua automaticamente!"
        $lblStatus.Text = "Aguardando aprovacao UAC..."
        [System.Windows.Forms.Application]::DoEvents()
        try { $p = Start-Process -FilePath "powershell.exe" -ArgumentList $argStr -Verb RunAs -WindowStyle Hidden -PassThru }
        catch {
            Set-Verdict $prevL $prevT $prevD
            Remove-Item $paramFile -Force -ErrorAction SilentlyContinue
            [System.Windows.Forms.MessageBox]::Show("Login de suporte (UAC) cancelado.", "Permissao Cancelada", "OK", "Information") | Out-Null
            return $null
        }
        Set-Verdict "INFO" "PERMISSAO LIBERADA! Executando '$FriendlyLabel'..." "Aguarde enquanto o PowerShell/CMD conclui..."
    }
    while (-not $p.HasExited) { [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 120 }
    Set-Verdict $prevL $prevT $prevD
    Remove-Item $paramFile -Force -ErrorAction SilentlyContinue
    if (Test-Path $resultFile) {
        try { $d = Get-Content $resultFile -Raw -Encoding UTF8 | ConvertFrom-Json; Remove-Item $resultFile -Force -ErrorAction SilentlyContinue; return $d } catch { return $null }
    }
    return $null
}

function Populate-ProvisionTargets($aud) {
    $cmbDetected.Items.Clear()
    $script:TargetChoices = New-Object System.Collections.ArrayList
    if ($aud -and $aud.Printers) {
        foreach ($pr in $aud.Printers) {
            if ($pr.ConnType -eq "Virtual / Sistema") { continue }
            $cm = if ($pr.ConnType -match "USB") { "USB" } elseif ($pr.IP -match "^\d+\.") { "TCPIP" } else { "USB" }
            $pt = if ($cm -eq "TCPIP") { $pr.IP } else { $pr.Port }
            $cleanN = ($pr.Name -replace "\s*\(Copiar\s*\d+\)","").Trim()
            $lbl = "[$cm] $cleanN ($pt)"
            [void]$script:TargetChoices.Add([PSCustomObject]@{ Model=$cleanN; FinalName=$cleanN; ConnMode=$cm; PortOrIp=$pt })
            [void]$cmbDetected.Items.Add($lbl)
        }
    }
    foreach ($up in @(Get-PrinterPort -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "^USB00" })) {
        $lbl = "[USB] $($up.Name)"
        [void]$script:TargetChoices.Add([PSCustomObject]@{ Model="Impressora USB"; FinalName="Impressora Principal"; ConnMode="USB"; PortOrIp=$up.Name })
        [void]$cmbDetected.Items.Add($lbl)
    }
    if ($aud -and $aud.LanPrinters) {
        foreach ($lp in $aud.LanPrinters) {
            $lbl = "[Rede] $($lp.Model) ($($lp.IP))"
            [void]$script:TargetChoices.Add([PSCustomObject]@{ Model=$lp.Model; FinalName=$lp.Model; ConnMode="TCPIP"; PortOrIp=$lp.IP })
            [void]$cmbDetected.Items.Add($lbl)
        }
    }
    if ($cmbDetected.Items.Count -eq 0) { [void]$cmbDetected.Items.Add("(Manual — informe Modelo e Porta/IP)") }
    $cmbDetected.SelectedIndex = 0
}

function Populate-DriverSearchList([string]$query) {
    $lvDrivers.Items.Clear()
    $items = Search-UniversalDrivers -ModelQuery $query -OnStatus { param($m) $lblStatus.Text=$m; $statusStrip.Refresh(); [System.Windows.Forms.Application]::DoEvents() }
    $script:SearchDriverItems = @($items)
    foreach ($it in $script:SearchDriverItems) {
        $lvi = New-Object System.Windows.Forms.ListViewItem($it.SourceLbl)
        [void]$lvi.SubItems.Add($it.CompatLbl); [void]$lvi.SubItems.Add($it.Name); [void]$lvi.SubItems.Add($it.Type); [void]$lvi.SubItems.Add($it.Value)
        if ($script:IsDomain -and -not $it.DomainSafe) { $lvi.BackColor=[System.Drawing.Color]::FromArgb(254,242,242); $lvi.ForeColor=[System.Drawing.Color]::FromArgb(153,27,27) }
        elseif ($it.DomainSafe) { $lvi.BackColor=[System.Drawing.Color]::FromArgb(240,253,244); $lvi.ForeColor=[System.Drawing.Color]::FromArgb(22,101,52) }
        [void]$lvDrivers.Items.Add($lvi)
    }
    if ($lvDrivers.Items.Count -gt 0) { $lvDrivers.Items[0].Selected = $true }
    $lblStatus.Text = "Encontrados $($script:SearchDriverItems.Count) driver(s)."
}

function Run-AuditUI([string]$Mode) {
    $btnMedAudit.Enabled=$false; $btnFullAudit.Enabled=$false; $btnAutoFix.Enabled=$false
    $lvPrinters.Items.Clear(); $lvChecks.Items.Clear()
    Set-Verdict "INFO" "Executando Inspecao $Mode..." "Auditando impressoras, portas, IP, 0x00000bbb, 0x000007d1, WPP e preparando plano de correcao automatico..."

    $aud = Run-PrinterInspection -Level $Mode -OnProgress { param($m) $lblStatus.Text=$m; $statusStrip.Refresh() } -OnPrinter {
        param($pi)
        $item = New-Object System.Windows.Forms.ListViewItem($pi.Name)
        [void]$item.SubItems.Add($pi.Driver); [void]$item.SubItems.Add($pi.ConnType); [void]$item.SubItems.Add($pi.Port)
        [void]$item.SubItems.Add($pi.IP); [void]$item.SubItems.Add($pi.Status); [void]$item.SubItems.Add($pi.NetTest)
        if ($pi.Status -match "INCOMPLETA|OFFLINE|Error") { $item.BackColor=[System.Drawing.Color]::FromArgb(254,242,242); $item.ForeColor=[System.Drawing.Color]::FromArgb(153,27,27) }
        elseif ($pi.IsEpson) { $item.BackColor=[System.Drawing.Color]::FromArgb(239,246,255); $item.ForeColor=[System.Drawing.Color]::FromArgb(30,64,175) }
        [void]$lvPrinters.Items.Add($item); $lvPrinters.Refresh()
    } -OnCheck {
        param($chk)
        $lvi = New-Object System.Windows.Forms.ListViewItem($chk.Status)
        [void]$lvi.SubItems.Add($chk.Category); [void]$lvi.SubItems.Add($chk.Detail); [void]$lvi.SubItems.Add($chk.Fix)
        switch ($chk.Status) {
            "OK"    { $lvi.BackColor=[System.Drawing.Color]::FromArgb(240,253,244); $lvi.ForeColor=[System.Drawing.Color]::FromArgb(22,101,52) }
            "ERRO"  { $lvi.BackColor=[System.Drawing.Color]::FromArgb(254,242,242); $lvi.ForeColor=[System.Drawing.Color]::FromArgb(153,27,27) }
            "AVISO" { $lvi.BackColor=[System.Drawing.Color]::FromArgb(255,251,235); $lvi.ForeColor=[System.Drawing.Color]::FromArgb(146,64,14) }
            default { $lvi.BackColor=[System.Drawing.Color]::White; $lvi.ForeColor=[System.Drawing.Color]::FromArgb(51,65,85) }
        }
        [void]$lvChecks.Items.Add($lvi); $lvChecks.Refresh()
    }

    # Ordena ERRO -> AVISO -> OK -> INFO
    $prio = @{ "ERRO"=0; "AVISO"=1; "OK"=2; "INFO"=3 }
    $lvChecks.BeginUpdate(); $lvChecks.Items.Clear()
    foreach ($chk in ($aud.Checks | Sort-Object { if($prio.ContainsKey($_.Status)){$prio[$_.Status]}else{9} })) {
        $lvi = New-Object System.Windows.Forms.ListViewItem($chk.Status)
        [void]$lvi.SubItems.Add($chk.Category); [void]$lvi.SubItems.Add($chk.Detail); [void]$lvi.SubItems.Add($chk.Fix)
        switch ($chk.Status) {
            "OK"    { $lvi.BackColor=[System.Drawing.Color]::FromArgb(240,253,244); $lvi.ForeColor=[System.Drawing.Color]::FromArgb(22,101,52) }
            "ERRO"  { $lvi.BackColor=[System.Drawing.Color]::FromArgb(254,242,242); $lvi.ForeColor=[System.Drawing.Color]::FromArgb(153,27,27) }
            "AVISO" { $lvi.BackColor=[System.Drawing.Color]::FromArgb(255,251,235); $lvi.ForeColor=[System.Drawing.Color]::FromArgb(146,64,14) }
            default { $lvi.BackColor=[System.Drawing.Color]::White; $lvi.ForeColor=[System.Drawing.Color]::FromArgb(51,65,85) }
        }
        [void]$lvChecks.Items.Add($lvi)
    }
    $lvChecks.EndUpdate()

    for ($i=0; $i -lt $aud.Printers.Count -and $i -lt $lvPrinters.Items.Count; $i++) { $lvPrinters.Items[$i].SubItems[6].Text = $aud.Printers[$i].NetTest }

    $planShort = ($aud.AutoPlan.SummaryList | Select-Object -Unique | Select-Object -First 3) -join "  •  "
    $lblAutoPlan.Text = "SELECIONADO AUTOMATICAMENTE: $planShort"

    Set-Verdict $aud.VerdictLevel $aud.VerdictTitle $aud.VerdictSummary
    $txtGuide.Text = $aud.SolutionGuide
    $txtConsole.Text = "=== AUDITORIA ($Mode) - $($aud.Timestamp) ===`r`n" + ($aud.RawLog -join "`r`n")
    $lblStatus.Text = "Inspecao $Mode concluida | Impressoras: $($aud.Printers.Count) | IP: $($aud.MachineIP)"

    Populate-ProvisionTargets $aud
    $btnMedAudit.Enabled=$true; $btnFullAudit.Enabled=$true; $btnAutoFix.Enabled=$true
}

# ==============================================================================
# EVENTOS DOS BOTOES
# ==============================================================================
$btnMedAudit.Add_Click({ Run-AuditUI "Media" })
$btnFullAudit.Add_Click({ Run-AuditUI "Completa" })

$btnElevate.Add_Click({
    $args = "-NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File `"$ScriptPath`" -PendriveDir `"$PendriveDir`" -TargetUser `"$TargetUser`" -TargetProfile `"$TargetProfile`" -CapturedProxyEnable `"$CapturedProxyEnable`" -CapturedProxyServer `"$CapturedProxyServer`" -AutoMode `"Media`""
    try { $ep = Start-Process powershell.exe -ArgumentList $args -Verb RunAs -PassThru; if($ep){ Start-Sleep -Milliseconds 1000; $form.Close() } } catch {}
})

$btnAutoFix.Add_Click({
    if (-not $script:LastAudit) { Run-AuditUI "Media" }
    $planLines = ($script:LastAudit.AutoPlan.SummaryList | Select-Object -Unique | ForEach-Object { "- $_" }) -join "`r`n"
    $msg = "O Printer Doctor selecionou automaticamente as seguintes correcoes (com backup .reg no pendrive):`r`n`r`n$planLines`r`n`r`nAo final, sera mantida APENAS 1 impressora limpa (sem copias/WSD/teste), configurada em A4, Online, Padrao e com Pagina de Teste.`r`n`r`nSe o Windows pedir seu Login de Suporte (UAC), basta liberar. Continuar?"
    if ([System.Windows.Forms.MessageBox]::Show($msg, "Correcao Automatica (1 Clique)", "YesNo", "Question") -ne [System.Windows.Forms.DialogResult]::Yes) { return }

    $params = @{
        IsDomain             = $script:IsDomain
        FixSharedNet         = $script:LastAudit.AutoPlan.FixSharedNet
        FixSetupFlags        = $script:LastAudit.AutoPlan.FixSetupFlags
        ForceSafeClassDriver = $script:LastAudit.AutoPlan.ForceSafeClassDriver
    }
    $res = Invoke-ElevatedTaskWithWait -TaskName "AutoFixEverything" -TaskParams $params -FriendlyLabel "Correcao Automatica (1 Impressora Pronta)"
    if ($res) {
        $txtConsole.AppendText("`r`n`r`n" + $res.LogText + "`r`n")
        $tabs.SelectedTab = $tabConsole
        $lblStatus.Text = $res.Summary
        # Definir como padrao e enviar Pagina de Teste NA SESSAO DO OPERADOR LOGADO (evita 0x00000bbb da sessao oculta do suporte!)
        if ($res.Success -and $res.PrinterName) {
            try {
                cmd.exe /c "rundll32 printui.dll,PrintUIEntry /y /n `"$($res.PrinterName)`"" 2>&1 | Out-Null
                Start-Process -FilePath "rundll32.exe" -ArgumentList "printui.dll,PrintUIEntry /k /n `"$($res.PrinterName)`""
            } catch {}
        }
        [System.Windows.Forms.MessageBox]::Show($res.Summary + "`r`n`r`nPagina de teste disparada na sessao do usuario atual!", "Correcao Concluida", "OK", $(if($res.Success){"Information"}else{"Error"})) | Out-Null
        Run-AuditUI "Media"
    }
})

$btnPurgeDrv.Add_Click({
    if ([System.Windows.Forms.MessageBox]::Show("Isso vai remover todas as filas e pacotes Epson travados no DriverStore (pnputil /force — resolve 'driver em uso e1wf1cge.inf').`r`nDesconecte o cabo USB antes se for reinstalar. Continuar?", "Limpeza Profunda de Drivers Epson", "YesNo", "Warning") -ne [System.Windows.Forms.DialogResult]::Yes) { return }
    $res = Invoke-ElevatedTaskWithWait -TaskName "PurgeDriverStoreOnly" -TaskParams @{} -FriendlyLabel "Limpeza Profunda DriverStore"
    if ($res) {
        $txtConsole.AppendText("`r`n`r`n" + $res.LogText + "`r`n")
        [System.Windows.Forms.MessageBox]::Show($res.Summary, "Limpeza Concluida", "OK", "Information") | Out-Null
        Run-AuditUI "Media"
    }
})

$btnSfcDism.Add_Click({
    if ([System.Windows.Forms.MessageBox]::Show("Abrir CMD elevado executando DISM + SFC /scannow (5 a 15 min)?", "Reparo Windows", "YesNo", "Question") -eq [System.Windows.Forms.DialogResult]::Yes) {
        $null = Invoke-ElevatedTaskWithWait -TaskName "RunSfcDism" -TaskParams @{} -FriendlyLabel "DISM + SFC"
    }
})

$btnSaveRep.Add_Click({
    if (-not $script:LastAudit) { return }
    $relDir = Join-Path $PendriveDir "Relatorios"
    $full = $txtGuide.Text + "`r`n`r`n=== LOG E CONSOLE ===`r`n" + $txtConsole.Text
    try {
        if (-not (Test-Path $relDir)) { New-Item -ItemType Directory -Path $relDir -Force | Out-Null }
        $saved = Join-Path $relDir ("Auditoria_Impressoras_{0}_{1}.txt" -f $env:COMPUTERNAME, (Get-Date -Format "yyyyMMdd_HHmmss"))
        $full | Set-Content -Path $saved -Encoding UTF8
    } catch {
        $saved = Join-Path $env:TEMP ("Auditoria_Impressoras_{0}_{1}.txt" -f $env:COMPUTERNAME, (Get-Date -Format "yyyyMMdd_HHmmss"))
        $full | Set-Content -Path $saved -Encoding UTF8
    }
    [System.Windows.Forms.MessageBox]::Show("Relatorio salvo em:`r`n$saved", "Salvo", "OK", "Information") | Out-Null
})

$btnCopyRep.Add_Click({
    if ($txtGuide.Text) {
        [System.Windows.Forms.Clipboard]::SetText($txtGuide.Text)
        [System.Windows.Forms.MessageBox]::Show("Relatorio copiado!", "Copiado", "OK", "Information") | Out-Null
    }
})

# Eventos Aba 4
$cmbDetected.Add_SelectedIndexChanged({
    $idx = $cmbDetected.SelectedIndex
    if ($idx -ge 0 -and $idx -lt $script:TargetChoices.Count) {
        $ch = $script:TargetChoices[$idx]
        $txtModelSearch.Text = $ch.Model; $txtFinalName.Text = $ch.FinalName; $txtPortOrIp.Text = $ch.PortOrIp
        $cmbConnMode.SelectedIndex = if ($ch.ConnMode -eq "TCPIP") { 1 } elseif ($ch.ConnMode -eq "IPP") { 2 } else { 0 }
    }
})

$btnRefreshTargets.Add_Click({
    $lan = Scan-LanPrintersCore -OnProgress { param($m) $lblStatus.Text=$m; $statusStrip.Refresh() } -PumpUI
    if ($script:LastAudit) { $script:LastAudit.LanPrinters.Clear(); foreach($l in $lan){ [void]$script:LastAudit.LanPrinters.Add($l) } }
    Populate-ProvisionTargets $script:LastAudit
    $lblStatus.Text = "Deteccao concluida ($($lan.Count) na rede)."
})

$btnWebSearch.Add_Click({ $btnWebSearch.Enabled=$false; Populate-DriverSearchList $txtModelSearch.Text; $btnWebSearch.Enabled=$true })

$btnOpenVendor.Add_Click({
    $q = $txtModelSearch.Text.Trim()
    $url = switch -Regex ($q) {
        "epson|wf-|ecotank|m5899" { "https://www.epson.com.br/suporte" }
        "hp|laserjet|officejet"   { "https://support.hp.com/br-pt/drivers/printers" }
        "brother|dcp-|mfc-|hl-"   { "https://www.brother.com.br/suporte" }
        "canon|pixma|maxify"      { "https://www.canon.com.br/suporte" }
        "kyocera|ecosys"          { "https://www.kyoceradocumentsolutions.com/br/pt/support/downloads.html" }
        "ricoh"                   { "https://support.ricoh.com/" }
        "xerox"                   { "https://www.support.xerox.com/pt-br" }
        default                   { "https://www.catalog.update.microsoft.com/Search.aspx?q=" + [Uri]::EscapeDataString($q) }
    }
    Start-Process $url
})

$btnBrowseUsb.Add_Click({
    $drvFolder = Join-Path $PendriveDir "Drivers"
    if (-not (Test-Path $drvFolder)) { New-Item -ItemType Directory -Path $drvFolder -Force | Out-Null }
    $ofd = New-Object System.Windows.Forms.OpenFileDialog
    $ofd.InitialDirectory = $drvFolder; $ofd.Filter = "Drivers (*.exe;*.inf;*.cab;*.zip)|*.exe;*.inf;*.cab;*.zip|Todos (*.*)|*.*"
    if ($ofd.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
        $res = Invoke-ElevatedTaskWithWait -TaskName "RunDriverInstaller" -TaskParams @{ InstallerPath = $ofd.FileName } -FriendlyLabel "Executar Instalador"
        if ($res) { [System.Windows.Forms.MessageBox]::Show($res.Summary, "Instalador", "OK", "Information") | Out-Null }
    }
})

$btnCacheOnly.Add_Click({
    if ($lvDrivers.SelectedIndices.Count -eq 0) { [System.Windows.Forms.MessageBox]::Show("Selecione um driver Web na lista primeiro.", "Aviso", "OK", "Warning") | Out-Null; return }
    $sel = $script:SearchDriverItems[$lvDrivers.SelectedIndices[0]]
    if ($sel.Source -ne "WEB_URL" -and $sel.Source -ne "MS_CATALOG_GUID") { [System.Windows.Forms.MessageBox]::Show("Este driver ja e local/nativo.", "Info", "OK", "Information") | Out-Null; return }
    $cacheDir = Join-Path $PendriveDir "Drivers\Cache_Web"
    if (-not (Test-Path $cacheDir)) { New-Item -ItemType Directory -Path $cacheDir -Force | Out-Null }
    $lblStatus.Text = "Baixando driver para o pendrive..."; $statusStrip.Refresh(); [System.Windows.Forms.Application]::DoEvents()
    try {
        $dlUrl = $sel.Value
        if ($sel.Source -eq "MS_CATALOG_GUID") {
            $body = "updateIDs=" + [Uri]::EscapeDataString("[{`"size`":0,`"languages`":`"`",`"uidInfo`":`"$dlUrl`",`"updateID`":`"$dlUrl`"}]")
            $dlP = @{ Uri="https://www.catalog.update.microsoft.com/DownloadDialog.aspx"; Method="Post"; Body=$body; ContentType="application/x-www-form-urlencoded"; UseBasicParsing=$true; TimeoutSec=20 }
            if ($CapturedProxyEnable -eq "1" -and $CapturedProxyServer) { $pu = if($CapturedProxyServer -notmatch "^https?://"){"http://$CapturedProxyServer"}else{$CapturedProxyServer}; $dlP["Proxy"]=$pu; $dlP["ProxyUseDefaultCredentials"]=$true }
            $r = Invoke-WebRequest @dlP -ErrorAction Stop
            $cabs = @([regex]::Matches($r.Content, "https?://[^'`"\s]+\.cab") | ForEach-Object { $_.Value } | Select-Object -Unique)
            if ($cabs.Count -eq 0) { throw "Link .cab nao encontrado." }
            $dlUrl = $cabs[0]
        }
        $dest = Join-Path $cacheDir (Split-Path -Leaf ([Uri]$dlUrl).AbsolutePath)
        $reqP = @{ Uri=$dlUrl; OutFile=$dest; UseBasicParsing=$true; TimeoutSec=180 }
        if ($CapturedProxyEnable -eq "1" -and $CapturedProxyServer) { $pu = if($CapturedProxyServer -notmatch "^https?://"){"http://$CapturedProxyServer"}else{$CapturedProxyServer}; $reqP["Proxy"]=$pu; $reqP["ProxyUseDefaultCredentials"]=$true }
        Invoke-WebRequest @reqP -ErrorAction Stop
        [System.Windows.Forms.MessageBox]::Show("Salvo no pendrive:`r`n$dest", "Download OK", "OK", "Information") | Out-Null
        Populate-DriverSearchList $txtModelSearch.Text
    } catch { [System.Windows.Forms.MessageBox]::Show("Erro no download: $($_.Exception.Message)", "Erro", "OK", "Error") | Out-Null }
})

$btnProvision.Add_Click({
    if ($lvDrivers.SelectedIndices.Count -eq 0) { Populate-DriverSearchList $txtModelSearch.Text }
    if ($lvDrivers.SelectedIndices.Count -eq 0) { return }
    $sel = $script:SearchDriverItems[$lvDrivers.SelectedIndices[0]]
    $connCode = switch ($cmbConnMode.SelectedIndex) { 1{"TCPIP"} 2{"IPP"} default{"USB"} }
    $pName = $txtFinalName.Text.Trim(); $pPort = $txtPortOrIp.Text.Trim()
    $msg = "Instalar e deixar APENAS 1 impressora pronta?`r`n`r`n- Nome: $pName`r`n- Conexao: $connCode ($pPort)`r`n- Driver: $($sel.Name)`r`n`r`nTodas as duplicadas/WSD serao limpas e a impressora ficara em A4, Online, Padrao com Pagina de Teste."
    if ([System.Windows.Forms.MessageBox]::Show($msg, "Instalar e Deixar Pronta", "YesNo", "Question") -ne [System.Windows.Forms.DialogResult]::Yes) { return }

    $params = @{
        PrinterName=$pName; ConnMode=$connCode; PortOrIp=$pPort; DriverSource=$sel.Source; DriverValue=$sel.Value; DriverHint=$sel.Hint
        IsDomain=$script:IsDomain; ProxyEnable=$CapturedProxyEnable; ProxyServer=$CapturedProxyServer
        CleanOldBroken=$true; PrintTestPage=$true
    }
    $res = Invoke-ElevatedTaskWithWait -TaskName "ProvisionPrinter" -TaskParams $params -FriendlyLabel "Instalar 1 Impressora Pronta ($pName)"
    if ($res) {
        $txtConsole.AppendText("`r`n`r`n" + $res.LogText + "`r`n")
        $tabs.SelectedTab = $tabConsole
        if ($res.Success -and $res.PrinterName) {
            try {
                cmd.exe /c "rundll32 printui.dll,PrintUIEntry /y /n `"$($res.PrinterName)`"" 2>&1 | Out-Null
                Start-Process -FilePath "rundll32.exe" -ArgumentList "printui.dll,PrintUIEntry /k /n `"$($res.PrinterName)`""
            } catch {}
        }
        [System.Windows.Forms.MessageBox]::Show($res.Summary + "`r`n`r`nPagina de teste disparada na sessao do usuario atual!", "Concluido", "OK", $(if($res.Success){"Information"}else{"Error"})) | Out-Null
        Run-AuditUI "Media"
    }
})

$form.Add_Shown({
    $form.Activate()
    try { $split1.SplitterDistance = [Math]::Max(110, [int]($split1.Height * 0.36)) } catch {}
    $startMode = if ($AutoMode -eq "Completa") { "Completa" } else { "Media" }
    Run-AuditUI $startMode
    Populate-DriverSearchList $txtModelSearch.Text
})

[void]$form.ShowDialog()
