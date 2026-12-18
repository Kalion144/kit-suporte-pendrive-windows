# Printer Doctor 1.2.1 | perfil de rede WF-M5899
param(
    [ValidateSet('Inspecao','Completa','Direta','Configurar','Fila','Windows','Biblioteca')]
    [string]$Action = 'Inspecao',
    [string]$Ip = '',
    [string]$ExpectedHost = '',
    [string]$Package = ''
)
$ErrorActionPreference = 'Stop'
$modelDriver = 'EPSON WF-M5899 Series PCL6'
$regPrint = 'HKLM:\SYSTEM\CurrentControlSet\Control\Print'
$panelName = if ($ExpectedHost) { $ExpectedHost } else { 'a WF-M5899' }

# Sonda TCP reaproveitada do Printer Doctor Universal 1.2.0.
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


function Get-Endpoint {
    $targets = @(9100,631,80,443 | ForEach-Object { @{Key="$_";Host=$Ip;Port=$_} })
    $map = Test-TcpMultiCore -Targets $targets -TimeoutMs 1800
    $ident = ''
    if ($map['631']) { $ident = [DoctorTests]::ReadModel($Ip) }
    $conflict = $ident -and $ident -notmatch 'WF[\s-]?M5899\b'
    [pscustomobject]@{
        Raw=$map['9100']; Ipp=$map['631']; Http=$map['80']; Https=$map['443']
        Model=$ident; Conflict=[bool]$conflict
    }
}
function Show-Endpoint($e) {
    $open = @()
    if ($e.Raw) { $open+='9100 (RAW)' }
    if ($e.Ipp) { $open+='631 (IPP)' }
    if ($e.Http) { $open+='80 (Web)' }
    if ($e.Https) { $open+='443 (Web)' }
    if ($open.Count) { "[REDE] $Ip respondeu em $($open -join ', ')." }
    else { "[REDE] Sem resposta de $Ip em 9100, 631, 80 e 443. Confira a rede do PC e o IP LAN no painel." }
    if ($e.Conflict) { "[BLOQUEIO] Outro modelo respondeu ao IPP ($($e.Model)). Nenhuma impressão autorizada." }
    elseif ($e.Model) { "[MODELO] $($e.Model) via IPP. Confira o endereço no painel." }
    else { "[ATENÇÃO] Modelo não confirmado por IPP. Confira no painel se $panelName usa o IP LAN $Ip antes de prosseguir." }
}

function Get-Protection {
    $flag=(Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\WPP' -ErrorAction SilentlyContinue).WindowsProtectedPrintMode
    if ($flag -eq 1) { return $true }
    try {
        return [Windows.Graphics.Printing.ProtectedPrint.WindowsProtectedPrintInfo,Windows.Graphics.Printing.ProtectedPrint,ContentType=WindowsRuntime]::IsProtectedPrintEnabled
    } catch { return ($flag -eq 1) }
}
function Get-SpoolFolder {
    $path=(Get-ItemProperty "$regPrint\Printers" -ErrorAction SilentlyContinue).DefaultSpoolDirectory
    if (-not $path) { return "$env:SystemRoot\System32\spool\PRINTERS" }
    [Environment]::ExpandEnvironmentVariables($path)
}
function Get-LocalMonitor {
    (Get-ItemProperty "$regPrint\Monitors\Local Port" -ErrorAction SilentlyContinue).Driver
}
function Show-Events([int]$minutes) {
    foreach ($eventlog in 'Admin','Operational') {
        $logName = "Microsoft-Windows-PrintService/$eventlog"
        try {
            if (-not (Get-WinEvent -ListLog $logName -ErrorAction Stop).IsEnabled) {
                "[EVENTOS] $eventlog desativado. Configuração mantida."
                continue
            }
            $events = @(Get-WinEvent -FilterHashtable @{LogName=$logName;StartTime=(Get-Date).AddMinutes(-$minutes);Level=1,2,3} -MaxEvents 8 -ErrorAction Stop)
            foreach ($event in $events) {
                $msg = ($event.Message -replace '\s+',' ').Trim()
                "[HISTÓRICO] $($event.TimeCreated.ToString('dd/MM HH:mm:ss'))  $eventlog  ID $($event.Id)  $msg"
            }
        } catch {
            if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { "[EVENTOS] $eventlog sem alertas no intervalo consultado." }
            else { "[EVENTOS] $eventlog indisponível. $($_.Exception.Message)" }
        }
    }
}
function Test-Virtual([string]$kind) {
    $name = if ($kind -eq 'PDF') {'Microsoft Print to PDF'} else {'Microsoft XPS Document Writer'}
    $queue = @(Get-Printer -ErrorAction Stop | Where-Object Name -eq $name)[0]
    if (-not $queue) { return "[$kind] Fila ausente. Teste indisponível." }
    if ($queue.DriverName -notin @('Microsoft Print To PDF','Microsoft XPS Document Writer v4','Microsoft XPS Document Writer') -or
        $queue.PortName -ne 'PORTPROMPT:' -or ($kind -eq 'PDF') -ne ($queue.DriverName -eq 'Microsoft Print To PDF')) {
        return "[$kind] Teste suspenso. Confira a porta e o driver da fila virtual antes de imprimir."
    }
    $result = [DoctorTests]::PrintPage($name,$kind)
    return "[$kind] $result"
}
function Show-PdfProbe($test) {
    $test
    if ($test -match '^\[PDF\] FALHA') {
        "[WIN32] $([DoctorTests]::CheckSpool())"
        '[ANÁLISE] O teste Win32 abre um trabalho vazio em RAW na fila PDF. A recusa desse formato por uma fila virtual não comprova corrupção.'
    }
}
function Show-QueueSettings($queue) {
    try {
        $settings=Get-PrintConfiguration -PrinterObject $queue -ErrorAction Stop
        "[CONFIGURAÇÃO] $($queue.Name) | papel $($settings.PaperSize) | frente e verso $($settings.DuplexingMode)"
    } catch {
        "[ATENÇÃO] O Windows não conseguiu ler as preferências de $($queue.Name). $([DoctorTests]::ErrorText($_.Exception)) | $($_.FullyQualifiedErrorId)"
    }
}
function Show-SpoolAccess {
    $dest=Get-SpoolFolder
    if ($dest -match '^[A-Za-z]:\\') {
        try {
            $acl=Get-Acl -LiteralPath $dest -ErrorAction Stop
            "[PASTA] $dest | $($acl.Sddl)"
        } catch { "[PASTA] Não foi possível ler as permissões de $dest. $($_.Exception.Message)" }
    }
    try {
        $probe=[IO.Path]::GetTempFileName()
        [IO.File]::Delete($probe)
        '[TEMP] Gravação temporária disponível neste contexto.'
    } catch { "[ATENÇÃO] A pasta temporária deste contexto falhou. $($_.Exception.Message)" }
}
function Show-Windows {
    $spool=Get-Service Spooler
    "[WINDOWS] Spooler $($spool.Status) | Pasta $(Get-SpoolFolder)"
    if ($spool.Status -ne 'Running') { '[ATENÇÃO] O serviço está parado. Use Verificar Windows para iniciá-lo.'; return }
    $portSeen=@(Get-PrinterPort | Where-Object Name -eq 'PORTPROMPT:').Count -gt 0
    $key=Get-Item 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Ports' -ErrorAction SilentlyContinue
    $valueSeen=$key -and ($key.GetValueNames() -contains 'PORTPROMPT:')
    "[PORTA] PORTPROMPT: no spooler = $portSeen | no Registro = $valueSeen | Local Port = $(Get-LocalMonitor)"
    if (-not $portSeen) { '[ATENÇÃO] Porta de saída virtual ausente. Use Verificar Windows.' }
    if (Get-Protection) { '[POLÍTICA] Impressão protegida detectada. Usar IPP e preservar a política.' }
    else { '[POLÍTICA] Sem indicação de impressão protegida. As restrições do Windows e do domínio serão mantidas.' }
    $all = @(Get-Printer)
    foreach ($q in $all) {
        "[FILA] $($q.Name) | $($q.DriverName) | $($q.PortName) | $($q.PrinterStatus) | $($q.JobCount) pendente(s)"
        if ($q.Type -ne 'Connection' -and $q.Name -match 'WF-M5899|Microsoft Print to PDF') { Show-QueueSettings $q }
    }
    $pdf=Test-Virtual 'PDF'
    Show-PdfProbe $pdf
    if ($Action -eq 'Completa' -or $pdf -notlike '*OK,*') { Test-Virtual 'XPS' }
    if ($pdf -match 'FALHA') {
        '[ANÁLISE] O teste virtual falhou. Compare o contexto de suporte com o do operador em Verificar Windows. O erro isolado não identifica a causa.'
    }
}
function Show-Details {
    foreach ($sub in 'Monitors','Providers','Environments\Windows x64\Print Processors') {
        $items=@(Get-ChildItem -LiteralPath "$regPrint\$sub" -ErrorAction SilentlyContinue)
        foreach ($item in $items) {
            $file=$item.GetValue('Driver',$item.GetValue('Name',''))
            "[$($sub.Split('\')[-1])] $($item.PSChildName)  $file"
        }
    }
    foreach ($item in @(Get-PrinterDriver | Where-Object Name -match 'WF-M5899|IPP Class|Print To PDF|XPS Document')) {
        "[DRIVER] $($item.Name) | v$($item.MajorVersion) | $($item.InfPath)"
    }
    Show-SpoolAccess
    $gpo=Test-Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions'
    $connections=@(Get-ChildItem 'HKCU:\Printers\Connections' -ErrorAction SilentlyContinue)
    "[PERFIL] Conexões no perfil = $($connections.Count). Restrições de instalação registradas = $gpo."
    foreach ($conn in $connections) { "[CONEXÃO] $($conn.PSChildName)" }
    $root=Get-PnpDevice -InstanceId 'SWD\PRINTENUM\PRINTQUEUES' -ErrorAction SilentlyContinue
    if ($root) { "[PNP] Fila raiz = $($root.Status)." }
    else { '[PNP] Fila raiz não localizada ou consulta indisponível.' }
    $updates=@(Get-HotFix -ErrorAction SilentlyContinue | Sort-Object InstalledOn -Descending | Select-Object -First 5 -ExpandProperty HotFixID)
    "[HISTÓRICO] Atualizações recentes = $($updates -join ', ')."
}
function Show-Audit {
    $sys = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
    $os = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $addresses=@(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object IPAddress -notmatch '^(127\.|169\.254\.)' | Select-Object -ExpandProperty IPAddress)
    "[PC] $env:COMPUTERNAME | Windows $($os.CurrentBuild).$($os.UBR) | Domínio AD = $($sys.PartOfDomain) | IPv4 $($addresses -join ', ')"
    $ep=Get-Endpoint
    Show-Endpoint $ep
    try { Show-Windows } catch { "[ATENÇÃO] Consulta do Windows incompleta. $($_.Exception.Message)" }
    if ($Action -eq 'Completa') {
        try { Show-Details } catch { "[ATENÇÃO] Auditoria complementar incompleta. $($_.Exception.Message)" }
        Show-Events 2880
    } else { Show-Events 30 }
    if ($ep.Conflict) { return '[PRÓXIMO] Confira o endereço da WF-M5899. O modelo retornado é diferente.' }
    if ($ep.Raw) { return '[PRÓXIMO] Confira o IP no painel e use Testar rede. Depois configure a fila e teste pelo Windows.' }
    if ($ep.Ipp) { return '[PRÓXIMO] RAW 9100 indisponível. Verifique o IPP na Epson e use Configurar Epson.' }
    '[PRÓXIMO] Sem conexão de impressão. Confirme que o PC está na rede da Epson e confira o IP LAN.'
}
function Assert-Administrator {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'O Windows não liberou o acesso de administrador.' }
}
function Assert-QueueFree($queue) {
    if ($queue.Shared -or $queue.Type -eq 'Connection' -or $queue.Name.StartsWith('\\')) { throw 'Fila compartilhada ou gerenciada pelo servidor. Use a administração de impressão do servidor.' }
    if ($queue.Name -match '[*?\[\]]') { throw 'Nome da fila contém caracteres especiais. Verifique manualmente.' }
    if ($queue.JobCount -gt 0 -or @(Get-PrintJob -PrinterName $queue.Name -ErrorAction Stop).Count -gt 0) { throw 'Há documentos pendentes na fila. Aguarde o término antes de trocar a porta ou o driver.' }
}
function Repair-Windows {
    Assert-Administrator
    Show-SpoolAccess
    if ((Get-Service Spooler).Status -eq 'Stopped') { Start-Service Spooler; '[WINDOWS] Serviço Spooler iniciado.' }
    if ((Get-Service Spooler).Status -ne 'Running') { throw 'O serviço de impressão não está ativo.' }
    $monitor=Get-LocalMonitor
    if (-not $monitor -or [IO.Path]::GetFileName($monitor) -ne 'localspl.dll') { throw "O monitor Local Port exige análise do suporte ($monitor). Registro preservado." }
    $pdf='Microsoft Print to PDF'
    $q=@(Get-Printer | Where-Object Name -eq $pdf)[0]
    if ($q -and $q.DriverName -ne $pdf) { throw 'Fila PDF com driver inesperado. Alteração bloqueada.' }
    if (-not @(Get-PrinterDriver | Where-Object Name -eq $pdf).Count) {
        throw 'Driver Microsoft Print to PDF ausente. Verifique o recurso Imprimir em PDF da Microsoft em Recursos do Windows.'
    }
    if (-not @(Get-PrinterPort | Where-Object Name -eq 'PORTPROMPT:').Count) {
        Add-PrinterPort -Name 'PORTPROMPT:' -ErrorAction Stop
        if (-not @(Get-PrinterPort | Where-Object Name -eq 'PORTPROMPT:').Count) { throw 'Não foi possível validar PORTPROMPT:.' }
        '[WINDOWS] Porta local PORTPROMPT: restaurada.'
    }
    if (-not $q) {
        Add-Printer -Name $pdf -DriverName $pdf -PortName 'PORTPROMPT:' -ErrorAction Stop
        '[WINDOWS] Fila virtual ausente recriada.'
    } elseif ($q.PortName -ne 'PORTPROMPT:') {
        Assert-QueueFree $q
        "[ANTES] PDF em $($q.PortName)."
        Set-Printer -InputObject $q -PortName 'PORTPROMPT:' -ErrorAction Stop
        '[WINDOWS] Fila virtual vinculada a PORTPROMPT:.'
    } else { '[WINDOWS] Porta e fila já presentes. Configuração preservada.' }
    '[SUPORTE] Autoteste no contexto elevado'
    Show-PdfProbe (Test-Virtual 'PDF')
    Show-Events 5
}



function Get-TargetQueue($queues,$ports) {
    $found=@()
    foreach ($q in $queues) {
        $port=@($ports | Where-Object Name -eq $q.PortName)[0]
        $model=($q.Name+' '+$q.DriverName) -match '(?i)WF[- ]?M5899\b'
        $byHost=$ExpectedHost -and ($q.Name -match ('(^|[^\w-])'+[regex]::Escape($ExpectedHost)+'([^\w-]|$)'))
        $named=($byHost -and $model) -or $q.Name -eq "Epson WF-M5899 - $Ip"
        if (($q.Name+' '+$q.DriverName) -match '(?i)\bFAX\b|scanner') { continue }
        if ($named -or ($model -and $port.PrinterHostAddress -eq $Ip)) {
            if ($port.PrinterHostAddress -and $port.PrinterHostAddress -ne $Ip) {
                throw "A fila $($q.Name) aponta para outro endereço. Verifique o IP antes de trocar a porta."
            }
            $found+=$q
        }
    }
    if ($found.Count -gt 1) { throw 'Há várias filas associadas à Epson. Nenhuma delas foi modificada.' }
    if ($found.Count -eq 1) { return $found[0] }
    $possible=@($queues | Where-Object {
        ($_.Name+' '+$_.DriverName) -match 'WF[- ]?M5899\b' -and ($_.Name+' '+$_.DriverName) -notmatch 'FAX|scanner'
    })
    if ($possible.Count) { throw 'Outra fila WF-M5899 sem identificação inequívoca. Confira o dispositivo antes de criar outra fila.' }
    $names=@($ports | Where-Object PrinterHostAddress -eq $Ip | Select-Object -ExpandProperty Name)
    if (@($queues | Where-Object { $_.PortName -in $names -and $_.Name -notmatch 'FAX' }).Count) {
        throw 'Já existe uma fila com outro nome neste IP. Verifique-a para evitar duplicação.'
    }
}
function Get-DriverPcl {
    if (@(Get-PrinterDriver | Where-Object Name -eq $modelDriver).Count) { return }
    [Engine]::Stage($Package)
    $inf=Join-Path $Package 'E_JFP1CGE.INF'
    $cat=Join-Path $Package 'e_jfp1cge.cat'
    if (-not (Test-Path -LiteralPath $inf -PathType Leaf)) { throw 'O pacote PCL6 está incompleto.' }
    $sig=Get-AuthenticodeSignature -LiteralPath $cat
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Microsoft Windows Hardware Compatibility Publisher') {
        throw "Windows não validou o catálogo PCL6 ($($sig.Status)). Verifique a confiança nos certificados Microsoft."
    }
    $pnp=Join-Path ([Environment]::SystemDirectory) 'pnputil.exe'
    $out=& $pnp /add-driver $inf 2>&1
    $code=$LASTEXITCODE
    "[DRIVER] PnPUtil $code | $(($out -join ' ') -replace '\s+',' ')"
    if ($code -eq 3010) { throw 'O Windows solicitou reinicialização para concluir o driver. Salve o trabalho e tente após reiniciar.' }
    if ($code -ne 0) { throw "Falha ao adicionar o pacote Epson ao Windows. Código $code." }
    Add-PrinterDriver -Name $modelDriver -ErrorAction Stop
    if (-not @(Get-PrinterDriver | Where-Object Name -eq $modelDriver).Count) { throw 'O driver PCL6 não foi registrado pelo spooler.' }
    '[DRIVER] PCL6 da WF-M5899 registrado pelo Windows.'
}
function Get-PortForTarget($ports) {
    $portName="IP_$Ip"
    $p=@($ports | Where-Object Name -eq $portName)[0]
    if ($p -and ($p.PrinterHostAddress -ne $Ip -or $p.PortNumber -ne 9100 -or [int]$p.Protocol -ne 1)) {
        throw "A porta $portName já existe com outra configuração. Nenhuma porta existente foi modificada."
    }
    if (-not $p) {
        $p=@($ports | Where-Object { $_.PrinterHostAddress -eq $Ip -and $_.PortNumber -eq 9100 -and [int]$_.Protocol -eq 1 })[0]
    }
    if (-not $p) {
        Add-PrinterPort -Name $portName -PrinterHostAddress $Ip -PortNumber 9100 -ErrorAction Stop
        $p=Get-PrinterPort -Name $portName -ErrorAction Stop
    }
    if (-not $p -or $p.PrinterHostAddress -ne $Ip -or $p.PortNumber -ne 9100 -or [int]$p.Protocol -ne 1) { throw 'Windows não confirmou a porta TCP/IP RAW 9100.' }
    return $p.Name
}
function Set-EpsonNetwork($ep) {
    Assert-Administrator
    if ((Get-Service Spooler).Status -ne 'Running') { throw 'Inicie o spooler em Verificar Windows.' }
    $queues=@(Get-Printer)
    $ports=@(Get-PrinterPort)
    $queue=Get-TargetQueue $queues $ports
    $name="Epson WF-M5899 - $Ip"
    if ($queue) {
        $name=$queue.Name
        "[ANTES] $name | driver $($queue.DriverName) | porta $($queue.PortName)"
        Assert-QueueFree $queue
    }
    if ((Get-Protection) -or -not $ep.Raw) {
        if (-not $ep.Ipp -or -not $ep.Model) { throw 'É necessário IPP com identificação do modelo. Verifique IPP na Epson e a política de impressão do Windows.' }
        if ($queue) {
            if ($queue.DriverName -ne 'Microsoft IPP Class Driver' -or $queue.Name -ne "Epson WF-M5899 - $Ip") { throw 'Já existe uma fila para esta Epson. Instalação IPP paralela bloqueada para evitar cópia. Confira a fila e a política com o suporte.' }
        } else {
            Add-Printer -IppURL "http://$($Ip):631/ipp/print" -Name $name -ErrorAction Stop
            '[IPP] Descoberta solicitada pelo Windows.'
        }
        $after=Get-TargetQueue @(Get-Printer) @(Get-PrinterPort)
        if (-not $after -or $after.DriverName -ne 'Microsoft IPP Class Driver') { throw 'O Windows não confirmou a fila IPP. Confira o relatório antes de repetir.' }
    } else {
        Get-DriverPcl
        $dest=Get-PortForTarget $ports
        "[PORTA] $dest | RAW 9100 | $Ip"
        $before = Get-TargetQueue @(Get-Printer) @(Get-PrinterPort)
        if ([string]$queue.Name -ne [string]$before.Name -or [string]$queue.PortName -ne [string]$before.PortName -or [string]$queue.DriverName -ne [string]$before.DriverName) {
            throw 'A fila mudou durante a verificação. Faça outra inspeção.'
        }
        if ($before) {
            Assert-QueueFree $before
            if ($before.DriverName -ne $modelDriver -or $before.PortName -ne $dest) {
                try {
                    Set-Printer -InputObject $before -DriverName $modelDriver -PortName $dest -ErrorAction Stop
                    $check=Get-Printer -Name $name -ErrorAction Stop
                    if ($check.DriverName -ne $modelDriver -or $check.PortName -ne $dest) { throw 'Alteração não confirmada.' }
                } catch {
                    $why=$_.Exception.Message
                    try {
                        $current=Get-Printer -Name $name -ErrorAction Stop
                        if ($current.DriverName -ne $before.DriverName -or $current.PortName -ne $before.PortName) {
                            Assert-QueueFree $current
                            Set-Printer -InputObject $current -DriverName $before.DriverName -PortName $before.PortName -ErrorAction Stop
                            '[RECUPERAÇÃO] Solicitada restauração da porta e do driver anteriores.'
                        }
                    } catch { "[ATENÇÃO] Confira a configuração anterior no relatório. $($_.Exception.Message)" }
                    throw "Falha ao vincular o PCL6. $why"
                }
            } else { '[FILA] A configuração já corresponde à Epson na rede.' }
        } else {
            Add-Printer -Name $name -DriverName $modelDriver -PortName $dest -ErrorAction Stop
        }
        $after=Get-Printer -Name $name -ErrorAction Stop
        if ($after.DriverName -ne $modelDriver -or $after.PortName -ne $dest) { throw 'A configuração lida após a operação não confere.' }
    }
    Show-QueueSettings $after
    "[CONFIGURADA] $($after.Name) | $($after.DriverName) | $($after.PortName). Use Testar fila para verificar a impressão."
}
function Test-EpsonQueue {
    $ports=@(Get-PrinterPort)
    $q=Get-TargetQueue @(Get-Printer) $ports
    if (-not $q) { throw 'Fila da Epson não encontrada. Use Configurar Epson.' }
    $p=@($ports | Where-Object Name -eq $q.PortName)[0]
    if ($q.DriverName -eq 'Microsoft IPP Class Driver') {
        if ($q.Name -ne "Epson WF-M5899 - $Ip") { throw 'Não foi possível confirmar o IP desta fila IPP.' }
    } elseif ($p.PrinterHostAddress -ne $Ip -or $p.PortNumber -ne 9100 -or [int]$p.Protocol -ne 1 -or $q.DriverName -ne $modelDriver) {
        throw 'O driver ou a porta da fila ainda não correspondem ao PCL6 via rede. Use Configurar Epson.'
    }
    Assert-QueueFree $q
    if ($q.PrinterStatus -match 'Offline|Error|Paused|NotAvailable') { throw "Fila indisponível. Estado $($q.PrinterStatus)." }
    $result=[DoctorTests]::PrintPage($q.Name,'Fila')
    "[IMPRESSÃO] $result"
    if ($result -match 'FALHA') { Show-Events 3; throw 'O teste pelo Windows falhou. Compare o PDF e o teste direto no relatório.' }
}
if ($Action -eq 'Biblioteca') { return }
if (-not [DoctorTests]::ValidAddress($Ip)) { throw 'Use o endereço IPv4 da rede local indicado no painel da Epson.' }
if ($Action -in 'Inspecao','Completa') { Show-Audit; return }
if ($Action -eq 'Windows') { Repair-Windows; return }
$endpoint=Get-Endpoint
Show-Endpoint $endpoint
if ($endpoint.Conflict) { throw 'Modelo diferente de WF-M5899.' }
if (-not ($endpoint.Raw -or $endpoint.Ipp)) { throw 'Impressora inacessível. Confira IP, rede, cabo e energia antes de alterar o Windows.' }
switch ($Action) {
    'Direta' {
        if (-not $endpoint.Raw) { throw 'Porta RAW 9100 indisponível. Verifique se a porta está habilitada na Epson.' }
        [DoctorTests]::Direct($Ip)
        '[IMPRESSÃO] Página de rede enviada diretamente por TCP 9100. Confira a saída no papel.'
    }
    'Configurar' { Set-EpsonNetwork $endpoint }
    'Fila' { Test-EpsonQueue }
}
