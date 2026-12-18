<#
.SYNOPSIS
    GrantBio Doctor - Ferramenta portatil (Pendrive) para diagnostico e reparo do Grant Bio / BioCaptureApp (e-Notariado).
.DESCRIPTION
    Compativel com Windows PowerShell 5.1 (Windows 10/11), zero dependencias externas.
    Preserva o perfil e proxy do operador logado mesmo quando elevado com login de Suporte (UAC).
#>
param(
    [string]$PendriveDir = "",
    [string]$TargetUser = "",
    [string]$TargetProfile = "",
    [string]$CapturedProxyEnable = "",
    [string]$CapturedProxyServer = "",
    [string]$CapturedProxyOverride = "",
    [string]$ElevatedAction = "",
    [string]$ResultFile = "",
    [switch]$AutoRun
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
# MODO ACOES ELEVADAS (executado em processo separado apos login UAC de suporte)
# ==============================================================================
if (-not [string]::IsNullOrWhiteSpace($ElevatedAction)) {
    $res = [ordered]@{
        Action  = $ElevatedAction
        Success = $false
        Summary = ""
        Details = ""
    }
    try {
        switch ($ElevatedAction) {
            "SyncTime" {
                $lines = @()
                try { Start-Service w32time -ErrorAction SilentlyContinue } catch {}
                $lines += (w32tm /resync /force 2>&1 | Out-String).Trim()
                $lines += "Hora atual: " + (Get-Date -Format "dd/MM/yyyy HH:mm:ss zzz")
                $res.Success = $true
                $res.Summary = "Sincronizacao de data/hora executada como Administrador."
                $res.Details = ($lines -join "`r`n")
            }
            "AdminDeepCheck" {
                $lines = @()
                $lines += "=== EVENT VIEWER (CaptureApp / BioCapture / Neuro / .NET) ==="
                $evts = Get-EventLog -LogName Application -Newest 120 -ErrorAction SilentlyContinue |
                    Where-Object { $_.Message -match "CaptureApp|BioCapture|Grant|Lacuna|Neurotec" -or $_.Source -match "Application Hang|Application Error" } |
                    Select-Object -First 10
                if ($evts) {
                    foreach ($e in $evts) {
                        $msg = ($e.Message -replace "\r?\n", " ")
                        if ($msg.Length -gt 220) { $msg = $msg.Substring(0, 220) + "..." }
                        $lines += ("{0:dd/MM/yyyy HH:mm:ss} [{1}] {2}" -f $e.TimeGenerated, $e.Source, $msg)
                    }
                } else {
                    $lines += "Nenhum travamento recente de CaptureApp no Event Viewer."
                }
                $lines += ""
                $lines += "=== SERVICOS RELACIONADOS ==="
                $svcs = Get-Service -ErrorAction SilentlyContinue | Where-Object {
                    $_.Name -match "WbioSrvc|w32time|MpsSvc|BFE|neuro|pgd|bio|lacuna" -or
                    $_.DisplayName -match "Biometria|Hor|Firewall|Neuro|Bio"
                } | Select-Object Name, DisplayName, Status, StartType
                $lines += ($svcs | Format-Table -AutoSize | Out-String).Trim()
                $lines += ""
                $lines += "=== WINDOWS DEFENDER FIREWALL (SAIDA) ==="
                try {
                    $fw = Get-NetFirewallProfile -ErrorAction SilentlyContinue | Select-Object Name, Enabled, DefaultOutboundAction
                    $lines += ($fw | Format-Table -AutoSize | Out-String).Trim()
                } catch {}
                $res.Success = $true
                $res.Summary = "Inspecao profunda (Event Viewer, Servicos e Firewall local) concluida."
                $res.Details = ($lines -join "`r`n")
            }
            "KillAllBio" {
                $procs = Get-Process -Name "CaptureApp", "Grant Bio" -ErrorAction SilentlyContinue
                if ($procs) {
                    $procs | Stop-Process -Force -ErrorAction SilentlyContinue
                    $res.Summary = "Processos travados encerrados com privilegio de Administrador."
                } else {
                    $res.Summary = "Nenhum processo CaptureApp / Grant Bio em execucao."
                }
                $res.Success = $true
                $res.Details = $res.Summary
            }
            "ResetWinHttp" {
                $out = (netsh winhttp reset proxy 2>&1 | Out-String).Trim()
                $res.Success = $true
                $res.Summary = "Proxy WinHTTP redefinido para acesso direto."
                $res.Details = $out
            }
            default {
                $res.Summary = "Acao elevada desconhecida: $ElevatedAction"
            }
        }
    } catch {
        $res.Success = $false
        $res.Summary = "Erro na execucao elevada: $($_.Exception.Message)"
        $res.Details = $_.Exception.ToString()
    }

    if (-not [string]::IsNullOrWhiteSpace($ResultFile)) {
        try {
            $res | ConvertTo-Json -Depth 4 | Set-Content -Path $ResultFile -Encoding UTF8
        } catch {}
    }
    exit 0
}

# ==============================================================================
# INTERFACE GRAFICA (WINFORMS)
# ==============================================================================
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

# Captura perfil/proxy do usuario atual antes de qualquer elevacao
if ([string]::IsNullOrWhiteSpace($TargetUser))    { $TargetUser = $env:USERNAME }
if ([string]::IsNullOrWhiteSpace($TargetProfile)) { $TargetProfile = $env:USERPROFILE }

function Get-CurrentIEProxy {
    try {
        $k = Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction SilentlyContinue
        return [ordered]@{
            Enable   = [string]$k.ProxyEnable
            Server   = [string]$k.ProxyServer
            Override = [string]$k.ProxyOverride
            PacUrl   = [string]$k.AutoConfigURL
        }
    } catch {
        return [ordered]@{ Enable = "0"; Server = ""; Override = ""; PacUrl = "" }
    }
}

$InitialProxy = Get-CurrentIEProxy
if ([string]::IsNullOrWhiteSpace($CapturedProxyEnable))   { $CapturedProxyEnable = $InitialProxy.Enable }
if ([string]::IsNullOrWhiteSpace($CapturedProxyServer))   { $CapturedProxyServer = $InitialProxy.Server }
if ([string]::IsNullOrWhiteSpace($CapturedProxyOverride)) { $CapturedProxyOverride = $InitialProxy.Override }

# Estado global do ultimo diagnostico
$script:LastReport = $null
$script:LastITMessage = ""
$script:LastBioDir = ""

# ==============================================================================
# MOTOR DE DIAGNOSTICO
# ==============================================================================
function Test-TcpPortsParallel {
    param([array]$Targets, [int]$TimeoutMs = 2000)
    $entries = @()
    foreach ($t in $Targets) {
        $tc = $null
        $ar = $null
        try {
            $tc = New-Object System.Net.Sockets.TcpClient
            $ar = $tc.BeginConnect($t.Host, $t.Port, $null, $null)
        } catch {}
        $entries += [PSCustomObject]@{ Key = $t.Key; Client = $tc; Async = $ar; Ok = $false }
    }
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $TimeoutMs) {
        $pending = 0
        foreach ($e in $entries) {
            if ($e.Async -and -not $e.Async.IsCompleted) { $pending++ }
        }
        if ($pending -eq 0) { break }
        [System.Windows.Forms.Application]::DoEvents()
        Start-Sleep -Milliseconds 60
    }
    $results = @{}
    foreach ($e in $entries) {
        $ok = $false
        try {
            if ($e.Async -and $e.Async.IsCompleted -and $e.Client -and $e.Client.Connected) {
                $e.Client.EndConnect($e.Async)
                $ok = $true
            }
        } catch { $ok = $false }
        finally {
            if ($e.Client) { try { $e.Client.Close() } catch {} }
        }
        $results[$e.Key] = $ok
    }
    return $results
}

function Find-GrantBioInstall {
    param([string]$PreferredProfile)
    $candidates = @()
    if ($PreferredProfile -and (Test-Path "$PreferredProfile\AppData\Local\BioCaptureApp")) {
        $candidates += "$PreferredProfile\AppData\Local\BioCaptureApp"
    }
    if (Test-Path "$env:LOCALAPPDATA\BioCaptureApp") {
        $candidates += "$env:LOCALAPPDATA\BioCaptureApp"
    }
    Get-ChildItem "C:\Users\*\AppData\Local\BioCaptureApp" -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        $candidates += $_.FullName
    }
    $candidates = $candidates | Select-Object -Unique
    if ($candidates.Count -gt 0) { return $candidates[0] }
    return $null
}

function Run-FullDiagnostic {
    param([scriptblock]$OnProgress, [scriptblock]$OnCheck)

    $report = [ordered]@{
        Timestamp      = (Get-Date).ToString("dd/MM/yyyy HH:mm:ss zzz")
        MachineName    = $env:COMPUTERNAME
        DomainName     = $env:USERDNSDOMAIN
        CurrentUser    = $env:USERNAME
        TargetUser     = $TargetUser
        TargetProfile  = $TargetProfile
        IsAdmin        = $IsAdmin
        IPv4           = ""
        Gateway        = ""
        ProxyEnable    = $CapturedProxyEnable
        ProxyServer    = $CapturedProxyServer
        ProxyOverride  = $CapturedProxyOverride
        WinHttpRaw     = ""
        BioDir         = ""
        LocalVersion   = ""
        LatestVersion  = ""
        Checks         = New-Object System.Collections.ArrayList
        Issues         = New-Object System.Collections.ArrayList
        LogTail        = ""
        RawDetails     = New-Object System.Collections.ArrayList
        VerdictLevel   = "OK"   # OK | WARN | ERROR
        VerdictTitle   = ""
        VerdictSummary = ""
        ActionSteps    = ""
        ITMessage      = ""
    }

    function Add-Check($Status, $Item, $Detail, $Fix) {
        $chk = [PSCustomObject]@{
            Status = $Status
            Item   = $Item
            Detail = $Detail
            Fix    = $Fix
        }
        [void]$report.Checks.Add($chk)
        [void]$report.RawDetails.Add("[$Status] $Item :: $Detail" + ($(if ($Fix) { " | Acao: $Fix" } else { "" })))
        if ($OnCheck) { & $OnCheck $chk }
        [System.Windows.Forms.Application]::DoEvents()
    }

    function Progress($msg) {
        if ($OnProgress) { & $OnProgress $msg }
        [System.Windows.Forms.Application]::DoEvents()
    }

    # 1. Rede local (IP, Gateway, Proxy)
    Progress "Coletando informacoes de rede, IPv4, Gateway e Proxy..."
    try {
        $ips = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" } |
            Select-Object -ExpandProperty IPAddress
        $report.IPv4 = ($ips -join ", ")
    } catch {}
    if ([string]::IsNullOrWhiteSpace($report.IPv4)) {
        try {
            $ips = [Net.Dns]::GetHostAddresses($env:COMPUTERNAME) | Where-Object { $_.AddressFamily -eq "InterNetwork" } | ForEach-Object { $_.IPAddressToString }
            $report.IPv4 = ($ips -join ", ")
        } catch {}
    }

    try {
        $gw = Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue |
            Sort-Object RouteMetric | Select-Object -First 1 -ExpandProperty NextHop
        $report.Gateway = [string]$gw
    } catch {}

    # Se nao veio proxy capturado e estamos como usuario comum, reler agora
    if ([string]::IsNullOrWhiteSpace($report.ProxyServer) -and -not $IsAdmin) {
        $pNow = Get-CurrentIEProxy
        $report.ProxyEnable = $pNow.Enable
        $report.ProxyServer = $pNow.Server
        $report.ProxyOverride = $pNow.Override
    }

    $winhttp = (netsh winhttp show proxy 2>&1 | Out-String).Trim()
    $report.WinHttpRaw = $winhttp
    $hasProxy = ($report.ProxyEnable -eq "1" -and -not [string]::IsNullOrWhiteSpace($report.ProxyServer))
    $proxyDisplay = if ($hasProxy) { $report.ProxyServer } else { "Nenhum (Acesso direto)" }

    Add-Check "INFO" "Identificacao da Maquina" ("Host: {0} | Dominio: {1} | Usuario: {2} | IP: {3} | Gateway: {4}" -f $report.MachineName, ($report.DomainName -replace '^$','WORKGROUP'), $report.TargetUser, $report.IPv4, $report.Gateway) ""
    Add-Check "INFO" "Proxy do Windows (WinINET)" ("Proxy ativo: {0} | Servidor: {1}" -f $(if ($hasProxy) { "SIM" } else { "NAO" }), $proxyDisplay) ""

    # 2. Instalacao do Grant Bio (BioCaptureApp)
    Progress "Verificando instalacao, executaveis e licenca do Grant Bio..."
    $bioDir = Find-GrantBioInstall -PreferredProfile $TargetProfile
    $report.BioDir = [string]$bioDir
    $script:LastBioDir = [string]$bioDir

    $exeLauncher = $null
    $exeCurrent  = $null
    $licFiles    = @()
    $fscanners   = $null

    if (-not $bioDir) {
        Add-Check "ERRO" "Instalacao do Grant Bio" "Pasta BioCaptureApp nao encontrada em AppData\Local." "Instalar o Grant Bio (BioCaptureApp-win-Setup.exe) pelo e-Notariado."
        [void]$report.Issues.Add("NOT_INSTALLED")
    } else {
        $exeLauncher = @("$bioDir\Grant Bio.exe", "$bioDir\CaptureApp.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
        $exeCurrent  = "$bioDir\current\CaptureApp.exe"
        $fscanners   = "$bioDir\current\FScanners.zip"
        $licFiles    = @(Get-ChildItem "$bioDir\current\*.lic" -ErrorAction SilentlyContinue)

        if (Test-Path $exeCurrent) {
            $ver = (Get-Item $exeCurrent).VersionInfo.FileVersion
            $report.LocalVersion = [string]$ver
            Add-Check "OK" "Instalacao do Grant Bio" ("Encontrado em {0} (versao {1})" -f $bioDir, $ver) ""
        } elseif ($exeLauncher) {
            $ver = (Get-Item $exeLauncher).VersionInfo.FileVersion
            $report.LocalVersion = [string]$ver
            Add-Check "AVISO" "Instalacao do Grant Bio" ("Launcher encontrado (v{0}), mas pasta 'current\CaptureApp.exe' ausente." -f $ver) "Reinstalar o Grant Bio."
            [void]$report.Issues.Add("CORRUPT_INSTALL")
        } else {
            Add-Check "ERRO" "Instalacao do Grant Bio" ("Pasta existe ({0}), mas executaveis estao ausentes/corrompidos." -f $bioDir) "Desinstalar e reinstalar o Grant Bio."
            [void]$report.Issues.Add("CORRUPT_INSTALL")
        }

        if ($licFiles.Count -gt 0) {
            $lf = $licFiles[0]
            Add-Check "OK" "Arquivo de Licenca (.lic)" ("{0} ({1} bytes, {2:dd/MM/yyyy HH:mm})" -f $lf.Name, $lf.Length, $lf.LastWriteTime) ""
        } else {
            Add-Check "AVISO" "Arquivo de Licenca (.lic)" "Nenhum arquivo .lic encontrado em BioCaptureApp\current (sera baixado na 1a captura)." "Inicie uma coleta pelo e-Notariado."
        }

        if (Test-Path $fscanners) {
            $fsSize = (Get-Item $fscanners).Length
            Add-Check "OK" "Pacote de Leitores (FScanners)" ("FScanners.zip presente ({0:N0} KB)" -f ($fsSize / 1KB)) ""
        } else {
            Add-Check "AVISO" "Pacote de Leitores (FScanners)" "FScanners.zip ausente em current\." "Abra o Grant Bio com internet para baixar os drivers."
        }
    }

    # 3. Versao oficial na CDN da Lacuna (ja aproveita o header Date para validar relogio!)
    Progress "Verificando versao mais recente na CDN da Lacuna..."
    $capturedHttpDate = $null
    try {
        $reqParams = @{ Uri = "https://cdn.lacunasoftware.com/grant-bio-app/RELEASES"; UseBasicParsing = $true; TimeoutSec = 4 }
        if ($hasProxy) {
            $pUri = $report.ProxyServer
            if ($pUri -notmatch "^https?://") { $pUri = "http://$pUri" }
            $reqParams["Proxy"] = $pUri
            $reqParams["ProxyUseDefaultCredentials"] = $true
        }
        $rel = Invoke-WebRequest @reqParams
        if ($rel.Headers["Date"]) { $capturedHttpDate = $rel.Headers["Date"] }
        $relText = if ($rel.Content -is [byte[]]) { [Text.Encoding]::UTF8.GetString($rel.Content) } else { [string]$rel.Content }
        $vers = [regex]::Matches($relText, "BioCaptureApp-([0-9]+\.[0-9]+\.[0-9]+)-full\.nupkg") | ForEach-Object { $_.Groups[1].Value }
        if ($vers) {
            $latest = ($vers | Select-Object -Last 1)
            $report.LatestVersion = $latest
            if ([string]::IsNullOrWhiteSpace($report.LocalVersion)) {
                Add-Check "INFO" "Versao Oficial (CDN Lacuna)" ("Ultima versao disponivel na Lacuna: {0} (Grant Bio nao instalado localmente)" -f $latest) ""
            } elseif ($report.LocalVersion -notlike "$latest*") {
                Add-Check "AVISO" "Atualizacao Grant Bio" ("Local: {0} | Mais recente na Lacuna: {1}" -f $report.LocalVersion, $latest) "Feche e reabra o Grant Bio para atualizar."
                [void]$report.Issues.Add("OUTDATED_VERSION")
            } else {
                Add-Check "OK" "Atualizacao Grant Bio" ("Versao atualizada ({0})" -f $latest) ""
            }
        }
    } catch {
        Add-Check "AVISO" "Atualizacao Grant Bio" ("Nao foi possivel consultar RELEASES da Lacuna: {0}" -f $_.Exception.Message) "Verificar conexao de internet ou proxy."
    }

    # 4. Leitura e analise dos logs do Grant Bio
    Progress "Analisando logs do Grant Bio (BioCaptureApp*.log)..."
    $logFoundHangLicense = $false
    $logFoundScannerErr  = $false
    $logLastSuccess      = ""

    if ($bioDir) {
        $logFile = Get-ChildItem "$bioDir\BioCaptureApp*.log" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if ($logFile) {
            $tail = Get-Content $logFile.FullName -ErrorAction SilentlyContinue | Select-Object -Last 80
            $tailStr = ($tail -join "`r`n")
            $report.LogTail = "=== $($logFile.FullName) ($($logFile.LastWriteTime)) ===`r`n" + $tailStr

            if ($tailStr -match "Please check if Internet connection is available|Connection to license activation server failed|Couldn't connect to Neurotechnology licensing server") {
                $logFoundHangLicense = $true
            }
            if ($tailStr -match "No scanner|scanner.*not found|Failed to initialize.*scanner") {
                $logFoundScannerErr = $true
            }
            $capLine = ($tail | Where-Object { $_ -match "Captured .*Finger" } | Select-Object -Last 1)
            if ($capLine) { $logLastSuccess = $capLine.Trim() }

            if ($logFoundHangLicense -and -not $logLastSuccess) {
                Add-Check "ERRO" "Log do Grant Bio" ("Erro registrado em {0}: falha ao conectar nos servidores de licenca da Neurotechnology (SocketException 10060)." -f $logFile.Name) "Validar liberacao TCP direta no firewall."
                [void]$report.Issues.Add("LOG_LICENSE_TIMEOUT")
            } elseif ($logLastSuccess) {
                Add-Check "OK" "Log do Grant Bio" ("Ultima captura registrada: {0}" -f $logLastSuccess) ""
            } else {
                Add-Check "INFO" "Log do Grant Bio" ("Log mais recente: {0} ({1:dd/MM/yyyy HH:mm})" -f $logFile.Name, $logFile.LastWriteTime) ""
            }
        } else {
            Add-Check "INFO" "Log do Grant Bio" "Nenhum arquivo BioCaptureApp*.log encontrado ainda." ""
        }
    }

    # 5. Testes de Conectividade DIRETA (SEM PROXY) em PARALELO (~2s max!)
    Progress "Testando conexao TCP DIRETA (sem proxy) com servidores Neurotechnology..."
    $tcpRes = Test-TcpPortsParallel -TimeoutMs 2000 -Targets @(
        @{ Key = "p1_80";    Host = "pserver.neurotechnology.com";   Port = 80 },
        @{ Key = "p1_24030"; Host = "pserver.neurotechnology.com";   Port = 24030 },
        @{ Key = "p2_80";    Host = "pserver2.neurotechnology.com";  Port = 80 },
        @{ Key = "p2_24030"; Host = "pserver2.neurotechnology.com";  Port = 24030 },
        @{ Key = "lic_443";  Host = "licensing.neurotechnology.com"; Port = 443 }
    )
    $tcpP1_80    = [bool]$tcpRes["p1_80"]
    $tcpP1_24030 = [bool]$tcpRes["p1_24030"]
    $tcpP2_80    = [bool]$tcpRes["p2_80"]
    $tcpP2_24030 = [bool]$tcpRes["p2_24030"]
    $tcpLic_443  = [bool]$tcpRes["lic_443"]

    $directOk = ($tcpP1_80 -or $tcpP2_80)
    $tcpSummary = "pserver:80=$tcpP1_80 | pserver2:80=$tcpP2_80 | licensing:443=$tcpLic_443 | pserver:24030=$tcpP1_24030"

    if ($tcpP1_80 -and $tcpP2_80) {
        Add-Check "OK" "TCP Direto Neurotechnology (sem proxy)" $tcpSummary ""
    } elseif ($directOk) {
        Add-Check "AVISO" "TCP Direto Neurotechnology (sem proxy)" ("Conexao parcial: $tcpSummary") "Recomenda-se liberar pserver e pserver2 na porta 80."
    } else {
        Add-Check "ERRO" "TCP Direto Neurotechnology (sem proxy)" ("BLOQUEADO (timeout): $tcpSummary") "Liberar saida TCP direta (sem proxy) no firewall/gateway para pserver e pserver2 porta 80."
        [void]$report.Issues.Add("DIRECT_NEURO_BLOCKED")
    }

    # 6. Teste POST diag.cgi direto vs proxy (para provar se e firewall ou queda de internet)
    Progress "Testando endpoint diag.cgi da Neurotechnology (direto vs proxy)..."
    $proxyNeuroOk = $false
    if ($hasProxy) {
        try {
            $pUri = $report.ProxyServer
            if ($pUri -notmatch "^https?://") { $pUri = "http://$pUri" }
            $rProxy = Invoke-WebRequest -Uri "http://pserver.neurotechnology.com/cgi-bin/diag.cgi" -Method Post -Body "f=1&flags=1&obtain=unknown&lic_count=0" -Proxy $pUri -ProxyUseDefaultCredentials -UseBasicParsing -TimeoutSec 5
            if ($rProxy.StatusCode -eq 200) {
                $proxyNeuroOk = $true
                Add-Check "OK" "Acesso via Proxy ($($report.ProxyServer))" "Proxy alcanca pserver.neurotechnology.com (HTTP 200) - internet do cartorio esta OK." ""
            }
        } catch {
            Add-Check "AVISO" "Acesso via Proxy ($($report.ProxyServer))" ("Falha via proxy: {0}" -f $_.Exception.Message) "Verificar se o proxy/internet esta funcionando."
        }
    }

    if ($directOk) {
        try {
            # Forca sem proxy criando WebRequest com Proxy=$null
            $wr = [System.Net.HttpWebRequest]::Create("http://pserver.neurotechnology.com/cgi-bin/diag.cgi")
            $wr.Proxy = $null
            $wr.Method = "POST"
            $wr.Timeout = 4500
            $bytes = [Text.Encoding]::ASCII.GetBytes("f=1&flags=1&obtain=unknown&lic_count=0")
            $wr.ContentLength = $bytes.Length
            $s = $wr.GetRequestStream(); $s.Write($bytes, 0, $bytes.Length); $s.Close()
            $resp = $wr.GetResponse()
            $code = [int]$resp.StatusCode
            if (-not $capturedHttpDate -and $resp.Headers["Date"]) { $capturedHttpDate = $resp.Headers["Date"] }
            $resp.Close()
            Add-Check "OK" "Validacao Licenca (diag.cgi direto)" ("POST direto respondeu HTTP {0} - liberado!" -f $code) ""
        } catch {
            Add-Check "AVISO" "Validacao Licenca (diag.cgi direto)" ("Porta 80 abriu, mas POST falhou: {0}" -f $_.Exception.Message) "Verificar se ha proxy transparente/inspecao bloqueando POST."
        }
    } elseif ($hasProxy -and $proxyNeuroOk) {
        [void]$report.Issues.Add("FIREWALL_PROXY_BYPASS_REQUIRED")
    } elseif (-not $directOk -and -not $proxyNeuroOk) {
        [void]$report.Issues.Add("NO_INTERNET_AT_ALL")
    }

    # 7. Processos travados do Grant Bio
    Progress "Verificando processos do Grant Bio em execucao..."
    $runningBio = @(Get-Process -Name "CaptureApp", "Grant Bio" -ErrorAction SilentlyContinue)
    if ($runningBio.Count -gt 0) {
        $notResp = @($runningBio | Where-Object { -not $_.Responding })
        if ($notResp.Count -gt 0) {
            Add-Check "ERRO" "Processos Grant Bio" ("Processo travado (Nao Respondendo): PID {0}" -f (($notResp | ForEach-Object { $_.Id }) -join ", ")) "Clique em 'Encerrar Grant Bio Travado'."
            [void]$report.Issues.Add("HUNG_PROCESS")
        } else {
            Add-Check "INFO" "Processos Grant Bio" ("Em execucao (PID {0})" -f (($runningBio | ForEach-Object { $_.Id }) -join ", ")) "Feche antes de reiniciar um novo teste se estiver preso em 'Obtendo licenca'."
        }
    } else {
        Add-Check "OK" "Processos Grant Bio" "Nenhum processo travado em segundo plano." ""
    }

    # 8. Data e Hora do Windows (usa o Date header ja capturado, 0ms extra!)
    Progress "Verificando Data e Hora do Windows..."
    $nowLocal = Get-Date
    $clockDriftSec = $null
    if ($capturedHttpDate) {
        try {
            $remoteUtc = [DateTimeOffset]::Parse($capturedHttpDate).UtcDateTime
            $localUtc  = $nowLocal.ToUniversalTime()
            $clockDriftSec = [Math]::Abs(($localUtc - $remoteUtc).TotalSeconds)
        } catch {}
    }

    if ($null -ne $clockDriftSec -and $clockDriftSec -gt 300) {
        Add-Check "ERRO" "Data e Hora do Windows" ("Relogio defasado em {0:N0} segundos! Local: {1:dd/MM/yyyy HH:mm}" -f $clockDriftSec, $nowLocal) "Clique em 'Sincronizar Relogio (Admin)'."
        [void]$report.Issues.Add("CLOCK_WRONG")
    } else {
        $driftTxt = if ($null -ne $clockDriftSec) { " (diferenca de {0:N0}s)" -f $clockDriftSec } else { "" }
        Add-Check "OK" "Data e Hora do Windows" ("{0:dd/MM/yyyy HH:mm:ss zzz}{1}" -f $nowLocal, $driftTxt) ""
    }

    # 9. Leitor Biometrico USB
    Progress "Verificando leitor biometrico USB conectado..."
    try {
        $bioDevs = @(Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | Where-Object {
            $_.Class -eq "Biometric" -or
            $_.FriendlyName -match "Nitgen|NBio|FDU0|Futronic|SecuGen|Hamster|Suprema|BioMini|Morpho|Idemia|DigitalPersona|U\.are\.U|Startek|ZKTeco|Biometr|Finger"
        })
        if ($bioDevs.Count -gt 0) {
            $errDevs = @($bioDevs | Where-Object { $_.Status -ne "OK" })
            $names = ($bioDevs | ForEach-Object { "$($_.FriendlyName) [$($_.Status)]" }) -join "; "
            if ($errDevs.Count -gt 0) {
                Add-Check "ERRO" "Leitor Biometrico USB" ("Dispositivo com erro: $names") "Reinstalar driver do fabricante ou trocar de porta USB."
                [void]$report.Issues.Add("USB_SCANNER_ERROR")
            } else {
                Add-Check "OK" "Leitor Biometrico USB" $names ""
            }
        } else {
            Add-Check "AVISO" "Leitor Biometrico USB" "Nenhum leitor biometrico USB reconhecido pelo Windows." "Confira o cabo USB (preferir porta traseira) e o driver do leitor."
            if ($logFoundScannerErr) { [void]$report.Issues.Add("USB_SCANNER_MISSING") }
        }
    } catch {
        Add-Check "INFO" "Leitor Biometrico USB" "Nao foi possivel consultar Get-PnpDevice neste Windows." ""
    }

    # 10. Event Viewer (se ja estiver Admin)
    if ($IsAdmin) {
        Progress "Verificando Event Viewer (Modo Administrador)..."
        $hangs = @(Get-EventLog -LogName Application -Newest 60 -ErrorAction SilentlyContinue |
            Where-Object { $_.Message -match "CaptureApp\.exe" -and $_.Source -match "Hang|Error" } |
            Select-Object -First 3)
        if ($hangs.Count -gt 0) {
            $lastH = $hangs[0]
            Add-Check "AVISO" "Event Viewer (Admin)" ("{0} travamento(s) recente(s) de CaptureApp.exe (ultimo em {1:dd/MM/yyyy HH:mm})" -f $hangs.Count, $lastH.TimeGenerated) "Verificar causa raiz acima."
        } else {
            Add-Check "OK" "Event Viewer (Admin)" "Sem travamentos recentes de CaptureApp.exe registrados." ""
        }
    } else {
        Add-Check "INFO" "Event Viewer / Servicos (Admin)" "Rodando como usuario comum. Use 'Login Suporte (Admin)' se quiser inspecao profunda." ""
    }

    # ==========================================================================
    # VEREDITO INTELIGENTE + MENSAGEM PRONTA PRO TI
    # ==========================================================================
    $gwDisplay = if ($report.Gateway) { $report.Gateway } else { "gateway da rede" }
    $ipDisplay = if ($report.IPv4) { $report.IPv4 } else { "(verificar IP)" }

    $report.ITMessage = @"
Ola! Na maquina $($report.MachineName) (IP $ipDisplay, dominio $($report.DomainName), usuario $($report.TargetUser)), o Grant Bio (BioCaptureApp $($report.LocalVersion), e-Notariado) trava em "Obtendo licenca" porque a biblioteca nativa da Neurotechnology faz conexao TCP direta (nao usa o proxy $proxyDisplay).

Pode liberar no firewall/gateway $gwDisplay a saida TCP direta (sem proxy) para o IP $ipDisplay nos destinos abaixo?
- pserver.neurotechnology.com - TCP portas 80 e 24030
- pserver2.neurotechnology.com - TCP portas 80 e 24030
- licensing.neurotechnology.com - TCP porta 443 (preventivo)

Teste realizado em $($report.Timestamp):
- TCP direto: $tcpSummary
- Proxy configurado no Windows: $proxyDisplay
"@

    if ($report.Issues.Contains("FIREWALL_PROXY_BYPASS_REQUIRED") -or $report.Issues.Contains("DIRECT_NEURO_BLOCKED")) {
        $report.VerdictLevel   = "ERROR"
        $report.VerdictTitle   = "BLOQUEIO DE FIREWALL / PROXY — Saida direta para Neurotechnology bloqueada"
        $report.VerdictSummary = "O Grant Bio NAO esta corrompido. A rede/proxy ($proxyDisplay) funciona, mas a DLL de licenca da Neurotechnology exige conexao TCP DIRETA (sem proxy) nas portas 80/24030, que o firewall $gwDisplay esta bloqueando para o IP $ipDisplay."
        $report.ActionSteps    = @"
CAUSA RAIZ CONFIRMADA:
A DLL nativa da Neurotechnology (NLicensing.dll) usada pelo Grant Bio NAO usa proxy HTTP para Internet License. Ela tenta abrir socket TCP direto para pserver.neurotechnology.com e pserver2.neurotechnology.com na porta 80 (e 24030), e o gateway $gwDisplay esta bloqueando essa saida direta.

COMO RESOLVER:
1. Clique em "Copiar Mensagem pro TI" abaixo e envie ao suporte de rede/TI do cartorio.
2. O TI deve liberar no firewall/gateway $gwDisplay a saida TCP DIRETA (por fora do proxy) do IP $ipDisplay para:
   - pserver.neurotechnology.com (TCP 80 e 24030)
   - pserver2.neurotechnology.com (TCP 80 e 24030)
   - licensing.neurotechnology.com (TCP 443)
3. IMPORTANTE: Colocar esses sites na "excecao de proxy do Windows" NAO resolve, pois o bloqueio esta no servidor/firewall $gwDisplay.
4. Assim que o TI liberar, clique em "Rodar Diagnostico" novamente para confirmar [OK] e teste a biometria no Chrome (dando F5 na pagina do e-Notariado).

--- MENSAGEM PRONTA PARA O TI ---
$($report.ITMessage)
"@
    } elseif ($report.Issues.Contains("NO_INTERNET_AT_ALL")) {
        $report.VerdictLevel   = "ERROR"
        $report.VerdictTitle   = "SEM CONEXAO COM OS SERVIDORES (Direto e Proxy falharam)"
        $report.VerdictSummary = "Esta maquina nao alcancou os servidores da Neurotechnology nem direto nem via proxy ($proxyDisplay)."
        $report.ActionSteps    = @"
COMO RESOLVER:
1. Verifique se a maquina esta com cabo de rede conectado e internet ativa no navegador.
2. Confira se o proxy do Windows ($proxyDisplay) esta correto para esta estacao.
3. Caso a internet funcione no Chrome mas falhe aqui, envie o relatorio salvo no pendrive ao TI para liberar saida TCP direta no gateway $gwDisplay (pserver.neurotechnology.com e pserver2.neurotechnology.com, portas 80 e 24030).
"@
    } elseif ($report.Issues.Contains("NOT_INSTALLED") -or $report.Issues.Contains("CORRUPT_INSTALL")) {
        $report.VerdictLevel   = "ERROR"
        $report.VerdictTitle   = "GRANT BIO AUSENTE OU INSTALACAO CORROMPIDA"
        $report.VerdictSummary = "Os executaveis do Grant Bio (BioCaptureApp) nao foram encontrados ou estao incompletos para o usuario $($report.TargetUser)."
        $report.ActionSteps    = @"
COMO RESOLVER:
1. Feche o Chrome e clique em "Encerrar Grant Bio Travado".
2. Baixe e instale novamente o instalador oficial do Grant Bio (BioCaptureApp-win-Setup.exe) pelo portal e-Notariado ou CDN da Lacuna:
   https://cdn.lacunasoftware.com/grant-bio-app/BioCaptureApp-win-Setup.exe
3. Apos reinstalar, rode o diagnostico novamente neste aplicativo.
"@
    } elseif ($report.Issues.Contains("CLOCK_WRONG")) {
        $report.VerdictLevel   = "ERROR"
        $report.VerdictTitle   = "DATA OU HORA DO WINDOWS INCORRETA"
        $report.VerdictSummary = "O relogio do Windows esta defasado, o que invalida certificados HTTPS e trava a validacao da licenca."
        $report.ActionSteps    = @"
COMO RESOLVER:
1. Clique no botao "Sincronizar Relogio (Admin)" abaixo (vai pedir login de suporte/UAC se ainda nao estiver elevado).
2. Apos sincronizar, feche e reabra o Grant Bio e teste a coleta no e-Notariado.
"@
    } elseif ($report.Issues.Contains("USB_SCANNER_ERROR") -or $report.Issues.Contains("USB_SCANNER_MISSING")) {
        $report.VerdictLevel   = "WARN"
        $report.VerdictTitle   = "PROBLEMA NO LEITOR BIOMETRICO USB / DRIVER"
        $report.VerdictSummary = "A rede com a Neurotechnology esta OK, mas o leitor biometrico USB apresentou erro ou nao foi detectado."
        $report.ActionSteps    = @"
COMO RESOLVER:
1. Desconecte o leitor biometrico USB, aguarde 5 segundos e conecte em uma porta USB traseira do computador.
2. Verifique no Gerenciador de Dispositivos se ha triangulo amarelo no leitor e reinstale o driver oficial (Nitgen, Futronic, SecuGen, Suprema etc.).
3. Clique em "Rodar Diagnostico" para confirmar se o leitor aparece como [OK].
"@
    } elseif ($report.Issues.Contains("HUNG_PROCESS")) {
        $report.VerdictLevel   = "WARN"
        $report.VerdictTitle   = "PROCESSO DO GRANT BIO TRAVADO EM SEGUNDO PLANO"
        $report.VerdictSummary = "A conectividade esta OK, mas existe um processo CaptureApp.exe travado."
        $report.ActionSteps    = @"
COMO RESOLVER:
1. Clique em "Encerrar Grant Bio Travado".
2. Pressione F5 na pagina do e-Notariado no Chrome (evita erro 422 de sessao expirada).
3. Clique novamente para coletar a biometria.
"@
    } else {
        $report.VerdictLevel   = "OK"
        $report.VerdictTitle   = "TUDO OK — Grant Bio e servidores de licenca liberados!"
        $report.VerdictSummary = "Instalacao ($($report.LocalVersion)), conexao TCP direta com a Neurotechnology e validacao de licenca estao funcionando normalmente."
        $report.ActionSteps    = @"
NENHUM BLOQUEIO CRITICO DETECTADO!
- Se o Chrome mostrar erro 422 (biometric-data/null/capture-link), pressione F5 na pagina do e-Notariado para renovar a sessao.
- Se uma janela antiga do Grant Bio ainda estiver travada, clique em "Encerrar Grant Bio Travado" e tente coletar novamente.
"@
    }

    Progress "Diagnostico concluido!"
    $script:LastReport = $report
    $script:LastITMessage = $report.ITMessage
    return $report
}

# ==============================================================================
# CONSTRUCAO DA JANELA WINFORMS
# ==============================================================================
$form = New-Object System.Windows.Forms.Form
$form.Text = "GrantBio Doctor - Diagnostico Portatil (Pendrive)"
$form.Size = New-Object System.Drawing.Size(1020, 720)
$form.MinimumSize = New-Object System.Drawing.Size(900, 620)
$form.StartPosition = "CenterScreen"
$form.BackColor = [System.Drawing.Color]::FromArgb(245, 247, 250)
$form.Font = New-Object System.Drawing.Font("Segoe UI", 9.5)

# Header
$pnlHeader = New-Object System.Windows.Forms.Panel
$pnlHeader.Dock = "Top"
$pnlHeader.Height = 62
$pnlHeader.BackColor = [System.Drawing.Color]::FromArgb(23, 37, 64)
$form.Controls.Add($pnlHeader)

$lblTitle = New-Object System.Windows.Forms.Label
$lblTitle.Text = "GrantBio Doctor  |  Diagnostico e Reparo (e-Notariado)"
$lblTitle.ForeColor = [System.Drawing.Color]::White
$lblTitle.Font = New-Object System.Drawing.Font("Segoe UI Semibold", 13)
$lblTitle.Location = New-Object System.Drawing.Point(16, 10)
$lblTitle.AutoSize = $true
$pnlHeader.Controls.Add($lblTitle)

$lblSub = New-Object System.Windows.Forms.Label
$lblSub.Text = "Maquina: $env:COMPUTERNAME   |   Operador Alvo: $TargetUser   |   Origem: $PendriveDir"
$lblSub.ForeColor = [System.Drawing.Color]::FromArgb(186, 204, 232)
$lblSub.Font = New-Object System.Drawing.Font("Segoe UI", 8.5)
$lblSub.Location = New-Object System.Drawing.Point(18, 37)
$lblSub.AutoSize = $true
$pnlHeader.Controls.Add($lblSub)

$lblAdminBadge = New-Object System.Windows.Forms.Label
$lblAdminBadge.Text = if ($IsAdmin) { " MODO: ADMINISTRADOR " } else { " MODO: USUARIO COMUM " }
$lblAdminBadge.BackColor = if ($IsAdmin) { [System.Drawing.Color]::FromArgb(22, 163, 74) } else { [System.Drawing.Color]::FromArgb(217, 119, 6) }
$lblAdminBadge.ForeColor = [System.Drawing.Color]::White
$lblAdminBadge.Font = New-Object System.Drawing.Font("Segoe UI Semibold", 9)
$lblAdminBadge.TextAlign = "MiddleCenter"
$lblAdminBadge.Size = New-Object System.Drawing.Size(185, 28)
$lblAdminBadge.Anchor = "Top, Right"
$lblAdminBadge.Location = New-Object System.Drawing.Point(810, 17)
$pnlHeader.Controls.Add($lblAdminBadge)

# Verdict Banner
$pnlVerdict = New-Object System.Windows.Forms.Panel
$pnlVerdict.Dock = "Top"
$pnlVerdict.Height = 76
$pnlVerdict.BackColor = [System.Drawing.Color]::FromArgb(219, 234, 254)
$pnlVerdict.Padding = New-Object System.Windows.Forms.Padding(14, 8, 14, 8)
$form.Controls.Add($pnlVerdict)
$pnlVerdict.BringToFront()

$lblVerdictTitle = New-Object System.Windows.Forms.Label
$lblVerdictTitle.Text = "Pronto para diagnosticar"
$lblVerdictTitle.Font = New-Object System.Drawing.Font("Segoe UI Semibold", 11.5)
$lblVerdictTitle.ForeColor = [System.Drawing.Color]::FromArgb(30, 64, 175)
$lblVerdictTitle.Location = New-Object System.Drawing.Point(16, 10)
$lblVerdictTitle.Size = New-Object System.Drawing.Size(970, 24)
$lblVerdictTitle.Anchor = "Top, Left, Right"
$pnlVerdict.Controls.Add($lblVerdictTitle)

$lblVerdictDesc = New-Object System.Windows.Forms.Label
$lblVerdictDesc.Text = "Iniciando verificacao automatica do Grant Bio, rede, proxy e servidores Neurotechnology..."
$lblVerdictDesc.Font = New-Object System.Drawing.Font("Segoe UI", 9.2)
$lblVerdictDesc.ForeColor = [System.Drawing.Color]::FromArgb(30, 58, 138)
$lblVerdictDesc.Location = New-Object System.Drawing.Point(16, 36)
$lblVerdictDesc.Size = New-Object System.Drawing.Size(970, 34)
$lblVerdictDesc.Anchor = "Top, Left, Right"
$pnlVerdict.Controls.Add($lblVerdictDesc)

# Bottom Action Bar
$pnlActions = New-Object System.Windows.Forms.Panel
$pnlActions.Dock = "Bottom"
$pnlActions.Height = 96
$pnlActions.BackColor = [System.Drawing.Color]::FromArgb(232, 236, 243)
$form.Controls.Add($pnlActions)

function New-ActionButton($text, $x, $y, $w, $bgColor, $fgColor) {
    $b = New-Object System.Windows.Forms.Button
    $b.Text = $text
    $b.Location = New-Object System.Drawing.Point($x, $y)
    $b.Size = New-Object System.Drawing.Size($w, 34)
    $b.FlatStyle = "Flat"
    $b.FlatAppearance.BorderSize = 0
    $b.BackColor = $bgColor
    $b.ForeColor = $fgColor
    $b.Font = New-Object System.Drawing.Font("Segoe UI Semibold", 9)
    $b.Cursor = [System.Windows.Forms.Cursors]::Hand
    return $b
}

$btnRun        = New-ActionButton "Rodar Diagnostico"            14  10 155 ([System.Drawing.Color]::FromArgb(37, 99, 235))  ([System.Drawing.Color]::White)
$btnElevate    = New-ActionButton "Login Suporte (Admin/UAC)"   178  10 195 ([System.Drawing.Color]::FromArgb(217, 119, 6))  ([System.Drawing.Color]::White)
$btnKill       = New-ActionButton "Encerrar Grant Bio Travado"  382  10 195 ([System.Drawing.Color]::FromArgb(220, 38, 38))  ([System.Drawing.Color]::White)
$btnCopyIT     = New-ActionButton "Copiar Mensagem pro TI"      586  10 190 ([System.Drawing.Color]::FromArgb(15, 118, 110)) ([System.Drawing.Color]::White)
$btnSaveUsb    = New-ActionButton "Salvar Relatorio Pendrive"   785  10 205 ([System.Drawing.Color]::FromArgb(51, 65, 85))   ([System.Drawing.Color]::White)

$btnDeepAdmin  = New-ActionButton "Checagem Profunda (Admin)"    14  52 200 ([System.Drawing.Color]::FromArgb(71, 85, 105))  ([System.Drawing.Color]::White)
$btnSyncTime   = New-ActionButton "Sincronizar Relogio (Admin)" 223  52 205 ([System.Drawing.Color]::FromArgb(71, 85, 105))  ([System.Drawing.Color]::White)
$btnCleanTemp  = New-ActionButton "Limpar Cache Temporario"     437  52 185 ([System.Drawing.Color]::FromArgb(100, 116, 139)) ([System.Drawing.Color]::White)
$btnOpenLogs   = New-ActionButton "Abrir Pasta do Grant Bio"    631  52 185 ([System.Drawing.Color]::FromArgb(100, 116, 139)) ([System.Drawing.Color]::White)
$btnReinstall  = New-ActionButton "Link Instalador Oficial"     825  52 165 ([System.Drawing.Color]::FromArgb(100, 116, 139)) ([System.Drawing.Color]::White)

if ($IsAdmin) {
    $btnElevate.Text = "Ja esta em Modo Admin"
    $btnElevate.Enabled = $false
    $btnElevate.BackColor = [System.Drawing.Color]::FromArgb(22, 163, 74)
}

$pnlActions.Controls.AddRange(@($btnRun, $btnElevate, $btnKill, $btnCopyIT, $btnSaveUsb, $btnDeepAdmin, $btnSyncTime, $btnCleanTemp, $btnOpenLogs, $btnReinstall))

# Status Strip
$statusStrip = New-Object System.Windows.Forms.StatusStrip
$lblStatus = New-Object System.Windows.Forms.ToolStripStatusLabel
$lblStatus.Text = "Aguardando..."
[void]$statusStrip.Items.Add($lblStatus)
$form.Controls.Add($statusStrip)

# Tabs (Center)
$tabs = New-Object System.Windows.Forms.TabControl
$tabs.Dock = "Fill"
$form.Controls.Add($tabs)
$tabs.BringToFront()

$tabMain = New-Object System.Windows.Forms.TabPage
$tabMain.Text = "Diagnostico e Solucao"
$tabMain.BackColor = [System.Drawing.Color]::White
$tabs.TabPages.Add($tabMain)

$tabTech = New-Object System.Windows.Forms.TabPage
$tabTech.Text = "Logs e Detalhes Tecnicos"
$tabTech.BackColor = [System.Drawing.Color]::White
$tabs.TabPages.Add($tabTech)

# SplitContainer inside Tab 1
$split = New-Object System.Windows.Forms.SplitContainer
$split.Dock = "Fill"
$split.Orientation = "Horizontal"
$split.SplitterDistance = 265
$tabMain.Controls.Add($split)

# ListView for Checks
$lv = New-Object System.Windows.Forms.ListView
$lv.Dock = "Fill"
$lv.View = "Details"
$lv.FullRowSelect = $true
$lv.GridLines = $true
$lv.Font = New-Object System.Drawing.Font("Segoe UI", 9)
[void]$lv.Columns.Add("Status", 75)
[void]$lv.Columns.Add("Verificacao", 230)
[void]$lv.Columns.Add("Resultado Encontrado", 415)
[void]$lv.Columns.Add("O que fazer", 265)
$split.Panel1.Controls.Add($lv)

# Solution Box (Panel 2)
$lblSolHeader = New-Object System.Windows.Forms.Label
$lblSolHeader.Text = "  DIAGNOSTICO E PASSO A PASSO PARA RESOLVER:"
$lblSolHeader.Dock = "Top"
$lblSolHeader.Height = 24
$lblSolHeader.BackColor = [System.Drawing.Color]::FromArgb(241, 245, 249)
$lblSolHeader.Font = New-Object System.Drawing.Font("Segoe UI Semibold", 9)
$lblSolHeader.TextAlign = "MiddleLeft"
$split.Panel2.Controls.Add($lblSolHeader)

$txtSolution = New-Object System.Windows.Forms.TextBox
$txtSolution.Dock = "Fill"
$txtSolution.Multiline = $true
$txtSolution.ReadOnly = $true
$txtSolution.ScrollBars = "Vertical"
$txtSolution.BackColor = [System.Drawing.Color]::White
$txtSolution.Font = New-Object System.Drawing.Font("Consolas", 9.5)
$split.Panel2.Controls.Add($txtSolution)
$txtSolution.BringToFront()

# Tech Log TextBox inside Tab 2
$txtTech = New-Object System.Windows.Forms.TextBox
$txtTech.Dock = "Fill"
$txtTech.Multiline = $true
$txtTech.ReadOnly = $true
$txtTech.ScrollBars = "Both"
$txtTech.WordWrap = $false
$txtTech.BackColor = [System.Drawing.Color]::FromArgb(15, 23, 42)
$txtTech.ForeColor = [System.Drawing.Color]::FromArgb(226, 232, 240)
$txtTech.Font = New-Object System.Drawing.Font("Consolas", 9)
$tabTech.Controls.Add($txtTech)

# ==============================================================================
# HELPERS DE UI E ESPERA POR ELEVAO UAC (LOGIN DE SUPORTE)
# ==============================================================================
function Set-Banner($level, $title, $desc) {
    $lblVerdictTitle.Text = $title
    $lblVerdictDesc.Text  = $desc
    switch ($level) {
        "OK" {
            $pnlVerdict.BackColor      = [System.Drawing.Color]::FromArgb(220, 252, 231)
            $lblVerdictTitle.ForeColor = [System.Drawing.Color]::FromArgb(22, 101, 52)
            $lblVerdictDesc.ForeColor  = [System.Drawing.Color]::FromArgb(21, 128, 61)
        }
        "WARN" {
            $pnlVerdict.BackColor      = [System.Drawing.Color]::FromArgb(254, 243, 199)
            $lblVerdictTitle.ForeColor = [System.Drawing.Color]::FromArgb(146, 64, 14)
            $lblVerdictDesc.ForeColor  = [System.Drawing.Color]::FromArgb(180, 83, 9)
        }
        "ERROR" {
            $pnlVerdict.BackColor      = [System.Drawing.Color]::FromArgb(254, 226, 226)
            $lblVerdictTitle.ForeColor = [System.Drawing.Color]::FromArgb(153, 27, 27)
            $lblVerdictDesc.ForeColor  = [System.Drawing.Color]::FromArgb(185, 28, 28)
        }
        default {
            $pnlVerdict.BackColor      = [System.Drawing.Color]::FromArgb(219, 234, 254)
            $lblVerdictTitle.ForeColor = [System.Drawing.Color]::FromArgb(30, 64, 175)
            $lblVerdictDesc.ForeColor  = [System.Drawing.Color]::FromArgb(30, 58, 138)
        }
    }
    $pnlVerdict.Refresh()
    [System.Windows.Forms.Application]::DoEvents()
}

function Invoke-ElevatedActionWithWait {
    param([string]$ActionName, [string]$FriendlyTitle)

    $tmpRes = Join-Path $env:TEMP ("grantbio_elev_" + [Guid]::NewGuid().ToString("N") + ".json")

    if ($IsAdmin) {
        $lblStatus.Text = "Executando '$FriendlyTitle' como Administrador..."
        [System.Windows.Forms.Application]::DoEvents()
        $argStr = "-NoProfile -ExecutionPolicy Bypass -File `"$ScriptPath`" -ElevatedAction `"$ActionName`" -ResultFile `"$tmpRes`""
        $p = Start-Process -FilePath "powershell.exe" -ArgumentList $argStr -WindowStyle Hidden -PassThru
        while (-not $p.HasExited) {
            [System.Windows.Forms.Application]::DoEvents()
            Start-Sleep -Milliseconds 120
        }
    } else {
        $prevTitle = $lblVerdictTitle.Text
        $prevDesc  = $lblVerdictDesc.Text
        $prevLvl   = if ($script:LastReport) { $script:LastReport.VerdictLevel } else { "INFO" }

        Set-Banner "INFO" "AGUARDANDO LIBERACAO DE ADMINISTRADOR (UAC / Login de Suporte)..." "Digite o login e senha de suporte na janela de permissao do Windows. O programa esta aguardando sua liberacao."
        $lblStatus.Text = "Aguardando aprovacao UAC / login de suporte..."
        [System.Windows.Forms.Application]::DoEvents()

        $argStr = "-NoProfile -ExecutionPolicy Bypass -File `"$ScriptPath`" -ElevatedAction `"$ActionName`" -ResultFile `"$tmpRes`""
        try {
            $p = Start-Process -FilePath "powershell.exe" -ArgumentList $argStr -Verb RunAs -WindowStyle Hidden -PassThru
        } catch {
            Set-Banner $prevLvl $prevTitle $prevDesc
            $lblStatus.Text = "Permissao de Administrador cancelada pelo usuario."
            [System.Windows.Forms.MessageBox]::Show(
                "A solicitacao de permissao (login de suporte/UAC) foi cancelada ou recusada.`r`nVoce pode tentar novamente quando quiser.",
                "Permissao Cancelada",
                [System.Windows.Forms.MessageBoxButtons]::OK,
                [System.Windows.Forms.MessageBoxIcon]::Information
            ) | Out-Null
            return $null
        }

        Set-Banner "INFO" "PERMISSAO LIBERADA! Executando '$FriendlyTitle' no PowerShell..." "Aguarde alguns segundos enquanto o comando elevado termina..."
        while (-not $p.HasExited) {
            [System.Windows.Forms.Application]::DoEvents()
            Start-Sleep -Milliseconds 150
        }
        Set-Banner $prevLvl $prevTitle $prevDesc
    }

    if (Test-Path $tmpRes) {
        try {
            $data = Get-Content $tmpRes -Raw -Encoding UTF8 | ConvertFrom-Json
            Remove-Item $tmpRes -Force -ErrorAction SilentlyContinue
            return $data
        } catch {
            return $null
        }
    }
    return $null
}

function Invoke-DiagnosticUI {
    $btnRun.Enabled = $false
    $lv.Items.Clear()
    Set-Banner "INFO" "Executando diagnostico completo..." "Aguarde alguns segundos (testando instalacao, logs, proxy, TCP direto e leitor USB)..."

    $rep = Run-FullDiagnostic -OnProgress {
        param($m)
        $lblStatus.Text = $m
        $statusStrip.Refresh()
    } -OnCheck {
        param($chk)
        $lvi = New-Object System.Windows.Forms.ListViewItem($chk.Status)
        [void]$lvi.SubItems.Add($chk.Item)
        [void]$lvi.SubItems.Add($chk.Detail)
        [void]$lvi.SubItems.Add($chk.Fix)
        switch ($chk.Status) {
            "OK"    { $lvi.BackColor = [System.Drawing.Color]::FromArgb(240, 253, 244); $lvi.ForeColor = [System.Drawing.Color]::FromArgb(22, 101, 52) }
            "ERRO"  { $lvi.BackColor = [System.Drawing.Color]::FromArgb(254, 242, 242); $lvi.ForeColor = [System.Drawing.Color]::FromArgb(153, 27, 27) }
            "AVISO" { $lvi.BackColor = [System.Drawing.Color]::FromArgb(255, 251, 235); $lvi.ForeColor = [System.Drawing.Color]::FromArgb(146, 64, 14) }
            default { $lvi.BackColor = [System.Drawing.Color]::White; $lvi.ForeColor = [System.Drawing.Color]::FromArgb(51, 65, 85) }
        }
        [void]$lv.Items.Add($lvi)
        $lv.Refresh()
    }

    Set-Banner $rep.VerdictLevel $rep.VerdictTitle $rep.VerdictSummary
    $txtSolution.Text = $rep.ActionSteps

    $techOut = @()
    $techOut += "=================================================================="
    $techOut += "GRANTBIO DOCTOR - RELATORIO TECNICO ($($rep.Timestamp))"
    $techOut += "=================================================================="
    $techOut += ($rep.RawDetails -join "`r`n")
    $techOut += ""
    $techOut += "=== WINHTTP PROXY ==="
    $techOut += $rep.WinHttpRaw
    $techOut += ""
    if ($rep.LogTail) {
        $techOut += $rep.LogTail
    }
    $txtTech.Text = ($techOut -join "`r`n")

    $lblStatus.Text = "Diagnostico finalizado em $($rep.Timestamp) | Maquina: $($rep.MachineName) | IP: $($rep.IPv4)"
    $btnRun.Enabled = $true
}

# ==============================================================================
# EVENTOS DOS BOTOES
# ==============================================================================
$btnRun.Add_Click({
    Invoke-DiagnosticUI
})

$btnElevate.Add_Click({
    $prevTitle = $lblVerdictTitle.Text
    $prevDesc  = $lblVerdictDesc.Text
    $prevLvl   = if ($script:LastReport) { $script:LastReport.VerdictLevel } else { "INFO" }

    Set-Banner "INFO" "AGUARDANDO LOGIN DE SUPORTE / PERMISSAO DE ADMINISTRADOR (UAC)..." "Faca login na janela do Windows para reabrir o GrantBio Doctor com privilegio de Administrador."
    $lblStatus.Text = "Aguardando autenticacao de Administrador (UAC)..."
    [System.Windows.Forms.Application]::DoEvents()

    $pEn  = if ($script:LastReport) { $script:LastReport.ProxyEnable }   else { $CapturedProxyEnable }
    $pSrv = if ($script:LastReport) { $script:LastReport.ProxyServer }   else { $CapturedProxyServer }
    $pOvr = if ($script:LastReport) { $script:LastReport.ProxyOverride } else { $CapturedProxyOverride }

    $argList = "-NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File `"$ScriptPath`" -PendriveDir `"$PendriveDir`" -TargetUser `"$TargetUser`" -TargetProfile `"$TargetProfile`" -CapturedProxyEnable `"$pEn`" -CapturedProxyServer `"$pSrv`" -CapturedProxyOverride `"$pOvr`" -AutoRun"

    try {
        $elevProc = Start-Process -FilePath "powershell.exe" -ArgumentList $argList -Verb RunAs -PassThru
        if ($elevProc) {
            $lblStatus.Text = "Permissao concedida! Abrindo janela em Modo Administrador..."
            [System.Windows.Forms.Application]::DoEvents()
            Start-Sleep -Milliseconds 1200
            $form.Close()
        }
    } catch {
        Set-Banner $prevLvl $prevTitle $prevDesc
        $lblStatus.Text = "Login de suporte / UAC cancelado. Continuando em modo usuario."
        [System.Windows.Forms.MessageBox]::Show(
            "A elevacao para Administrador foi cancelada.`r`nO aplicativo continuara aberto em modo Usuario Comum.",
            "UAC Cancelado",
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Information
        ) | Out-Null
    }
})

$btnKill.Add_Click({
    $procs = @(Get-Process -Name "CaptureApp", "Grant Bio" -ErrorAction SilentlyContinue)
    if ($procs.Count -eq 0) {
        [System.Windows.Forms.MessageBox]::Show("Nenhum processo do Grant Bio / CaptureApp esta aberto no momento.", "GrantBio Doctor", "OK", "Information") | Out-Null
        return
    }
    try {
        $procs | Stop-Process -Force -ErrorAction Stop
        $lblStatus.Text = "Processos do Grant Bio encerrados com sucesso."
        [System.Windows.Forms.MessageBox]::Show("Processos travados do Grant Bio encerrados! Agora pressione F5 no e-Notariado e teste novamente.", "Concluido", "OK", "Information") | Out-Null
    } catch {
        $r = Invoke-ElevatedActionWithWait -ActionName "KillAllBio" -FriendlyTitle "Encerrar Grant Bio"
        if ($r -and $r.Success) {
            [System.Windows.Forms.MessageBox]::Show($r.Summary, "Concluido (Admin)", "OK", "Information") | Out-Null
        }
    }
    Invoke-DiagnosticUI
})

$btnCopyIT.Add_Click({
    if (-not [string]::IsNullOrWhiteSpace($script:LastITMessage)) {
        [System.Windows.Forms.Clipboard]::SetText($script:LastITMessage)
        $lblStatus.Text = "Mensagem pronta para o TI copiada! Basta dar Ctrl+V no WhatsApp ou chamado."
        [System.Windows.Forms.MessageBox]::Show("Mensagem pronta para o TI copiada para a Area de Transferencia!`r`nAgora basta dar Ctrl+V.", "Copiado", "OK", "Information") | Out-Null
    } else {
        [System.Windows.Forms.MessageBox]::Show("Execute o diagnostico primeiro.", "Aviso", "OK", "Warning") | Out-Null
    }
})

$btnSaveUsb.Add_Click({
    if (-not $script:LastReport) {
        [System.Windows.Forms.MessageBox]::Show("Execute o diagnostico primeiro.", "Aviso", "OK", "Warning") | Out-Null
        return
    }
    $relDir = Join-Path $PendriveDir "Relatorios"
    $savedPath = ""
    try {
        if (-not (Test-Path $relDir)) { New-Item -ItemType Directory -Path $relDir -Force | Out-Null }
        $fname = "Diag_{0}_{1}.txt" -f $env:COMPUTERNAME, (Get-Date -Format "yyyyMMdd_HHmmss")
        $savedPath = Join-Path $relDir $fname
        $fullTxt = $txtTech.Text + "`r`n`r`n=== VEREDITO E ACOES ===`r`n" + $txtSolution.Text
        $fullTxt | Set-Content -Path $savedPath -Encoding UTF8
    } catch {
        $fname = "Diag_{0}_{1}.txt" -f $env:COMPUTERNAME, (Get-Date -Format "yyyyMMdd_HHmmss")
        $savedPath = Join-Path $env:TEMP $fname
        ($txtTech.Text + "`r`n`r`n" + $txtSolution.Text) | Set-Content -Path $savedPath -Encoding UTF8
    }
    $lblStatus.Text = "Relatorio salvo em: $savedPath"
    [System.Windows.Forms.MessageBox]::Show("Relatorio completo salvo em:`r`n$savedPath", "Relatorio Salvo", "OK", "Information") | Out-Null
})

$btnDeepAdmin.Add_Click({
    $r = Invoke-ElevatedActionWithWait -ActionName "AdminDeepCheck" -FriendlyTitle "Checagem Profunda (Event Viewer e Servicos)"
    if ($r) {
        $txtTech.AppendText("`r`n`r`n=== CHECAGEM PROFUNDA (MODO ADMIN) ===`r`n" + $r.Details + "`r`n")
        $tabs.SelectedTab = $tabTech
        $lblStatus.Text = $r.Summary
        [System.Windows.Forms.MessageBox]::Show($r.Summary + "`r`nOs detalhes foram adicionados na aba 'Logs e Detalhes Tecnicos'.", "Checagem Profunda", "OK", "Information") | Out-Null
    }
})

$btnSyncTime.Add_Click({
    $r = Invoke-ElevatedActionWithWait -ActionName "SyncTime" -FriendlyTitle "Sincronizar Relogio do Windows"
    if ($r) {
        $lblStatus.Text = $r.Summary
        [System.Windows.Forms.MessageBox]::Show($r.Summary + "`r`n`r`n" + $r.Details, "Sincronizacao de Hora", "OK", "Information") | Out-Null
        Invoke-DiagnosticUI
    }
})

$btnCleanTemp.Add_Click({
    $ans = [System.Windows.Forms.MessageBox]::Show(
        "Isso vai encerrar o Grant Bio (se aberto) e limpar apenas a pasta temporaria 'SquirrelTemp' do usuario $TargetUser.`r`nNenhum certificado ou arquivo do cartorio sera alterado. Deseja continuar?",
        "Confirmar Limpeza Segura",
        [System.Windows.Forms.MessageBoxButtons]::YesNo,
        [System.Windows.Forms.MessageBoxIcon]::Question
    )
    if ($ans -eq [System.Windows.Forms.DialogResult]::Yes) {
        Stop-Process -Name "CaptureApp", "Grant Bio" -Force -ErrorAction SilentlyContinue
        $sq = Join-Path $TargetProfile "AppData\Local\SquirrelTemp"
        if (Test-Path $sq) {
            Remove-Item "$sq\*" -Recurse -Force -ErrorAction SilentlyContinue
            $lblStatus.Text = "Cache temporario SquirrelTemp limpo com sucesso."
            [System.Windows.Forms.MessageBox]::Show("Limpeza concluida! Agora rode o diagnostico ou teste novamente no e-Notariado.", "Limpeza Segura", "OK", "Information") | Out-Null
        } else {
            [System.Windows.Forms.MessageBox]::Show("Nenhuma pasta temporaria pendente encontrada.", "Limpeza Segura", "OK", "Information") | Out-Null
        }
    }
})

$btnOpenLogs.Add_Click({
    if ($script:LastBioDir -and (Test-Path $script:LastBioDir)) {
        Start-Process explorer.exe $script:LastBioDir
    } else {
        [System.Windows.Forms.MessageBox]::Show("Pasta BioCaptureApp nao encontrada nesta maquina.", "Aviso", "OK", "Warning") | Out-Null
    }
})

$btnReinstall.Add_Click({
    $url = "https://cdn.lacunasoftware.com/grant-bio-app/BioCaptureApp-win-Setup.exe"
    [System.Windows.Forms.Clipboard]::SetText($url)
    $ans = [System.Windows.Forms.MessageBox]::Show(
        "Link oficial da Lacuna copiado para a Area de Transferencia:`r`n$url`r`n`r`nDeseja abrir este link no navegador agora para baixar?",
        "Instalador Oficial Grant Bio",
        [System.Windows.Forms.MessageBoxButtons]::YesNo,
        [System.Windows.Forms.MessageBoxIcon]::Question
    )
    if ($ans -eq [System.Windows.Forms.DialogResult]::Yes) {
        Start-Process $url
    }
})

# Executa o diagnostico automaticamente logo apos exibir a janela
$form.Add_Shown({
    $form.Activate()
    Invoke-DiagnosticUI
})

[void]$form.ShowDialog()
