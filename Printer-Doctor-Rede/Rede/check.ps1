# Testes locais. Nenhuma fila, porta ou impressora real é alterada.
param([string]$Executable=(Join-Path $PSScriptRoot '..\PrinterDoctor-Rede.exe'))
$ErrorActionPreference='Stop'
[void][Reflection.Assembly]::LoadFrom((Resolve-Path $Executable))
. "$PSScriptRoot\Doctor.ps1" -Action Biblioteca -Ip '192.168.50.10' -ExpectedHost 'EPSONTEST'
$script:count=0
function Confirm-Test($condition,[string]$title) {
    if (-not $condition) { throw "Falha em $title" }
    $script:count++
    "OK $title"
}
function Expect-Block([scriptblock]$work,[string]$part) {
    $reason=''
    try { $null=& $work } catch { $reason=$_.Exception.Message }
    if ($reason -notlike "*$part*") {throw "Esperado '$part', recebido '$reason'."}
    Confirm-Test $true "bloqueio por $part"
}
function Assert-Administrator { }
function Get-Service { [pscustomobject]@{Status='Running'} }
function Get-PrintConfiguration { param($PrinterObject) [pscustomobject]@{PaperSize='A4';DuplexingMode='OneSided'} }
function Get-Printer { param([string]$Name) if ($Name) { $script:queues | Where-Object Name -eq $Name } else { $script:queues } }
function Get-PrinterPort { param([string]$Name) if ($Name) {$script:tcp | Where-Object Name -eq $Name} else {$script:tcp} }
function Get-PrinterDriver { [pscustomobject]@{ Name=$modelDriver } }
function Get-PrintJob { param([string]$PrinterName) if ($script:activeJob) { 'pendente' } }
function Get-Protection { $script:wpp }
function Add-PrinterPort { param($Name,$PrinterHostAddress,$PortNumber)
    $script:tcp+= [pscustomobject]@{Name=$Name;PrinterHostAddress=$PrinterHostAddress;PortNumber=$PortNumber;Protocol=1}
}
function Add-Printer { param($Name,$PortName,$DriverName,$IppURL)
    if($IppURL) { $DriverName='Microsoft IPP Class Driver'; $PortName='IPP-abc'; $script:ippSet=$IppURL }
    $script:queues+=[pscustomobject]@{Name=$Name;PortName=$PortName;DriverName=$DriverName;JobCount=0}
}
function Set-Printer { param($InputObject,$PortName,$DriverName)
    $script:setCount++
    $script:queues=@(foreach($queueItem in $script:queues) {
        if ($queueItem.Name -eq $InputObject.Name) { [pscustomobject]@{ Name=$queueItem.Name; PortName=$PortName;DriverName=$DriverName;JobCount=0 } }
        else { $queueItem }
    })
    if ($script:setFail) { $script:setFail=$false; throw '0x000007d1' }
}
function Reset-Fixture {
    $script:tcp=@();$script:wpp=$false;$script:setCount=0;$script:setFail=$false;$script:activeJob=$false
    $script:queues=@(
       [pscustomobject]@{Name='HP da sala';DriverName='HP';PortName='USB002';JobCount=0},
       [pscustomobject]@{Name='EPSONTEST (WF-M5899 Series)';DriverName='Microsoft IPP Class Driver';PortName='WSD-original';JobCount=0},
       [pscustomobject]@{Name='EPSONTEST FAX';DriverName='EPSON WF-M5899 Series FAX';PortName='USB004';JobCount=0}
    )
}
Reset-Fixture
$network=[pscustomobject]@{ Raw=$true; Ipp=$true; Model='EPSON WF-M5899 Series' }
$null=Set-EpsonNetwork $network
Confirm-Test ($script:setCount -eq 1 -and $script:queues.Count -eq 3 -and $script:queues[1].PortName -eq 'IP_192.168.50.10' -and $script:queues[1].DriverName -eq $modelDriver) 'reutiliza a fila WSD'
Confirm-Test ($script:queues[0].PortName -eq 'USB002' -and $script:queues[2].PortName -eq 'USB004') 'preserva HP e fax'
$null=Set-EpsonNetwork $network
Confirm-Test ($script:setCount -eq 1 -and $script:tcp.Count -eq 1 -and $script:queues.Count -eq 3) 'segunda execução sem cópias'
Reset-Fixture
$script:activeJob=$true
Expect-Block { Set-EpsonNetwork $network } 'documentos pendentes'
Confirm-Test ($script:setCount -eq 0 -and $script:tcp.Count -eq 0) 'fila ocupada não alterada'
Reset-Fixture
$script:queues+=$script:queues[1]
Expect-Block { Set-EpsonNetwork $network } 'várias filas'
Reset-Fixture
$script:queues[1].Name='EPSON WF-M5899 Series'
Expect-Block { Set-EpsonNetwork $network } 'sem identificação'
Reset-Fixture
$script:queues[1] | Add-Member NoteProperty Shared $true
Expect-Block { Set-EpsonNetwork $network } 'compartilhada'
Reset-Fixture
$script:tcp+= [pscustomobject]@{Name="IP_$Ip";PrinterHostAddress='192.168.50.11';PortNumber=9100;Protocol=1}
Expect-Block { Set-EpsonNetwork $network } 'outra configuração'
Reset-Fixture
$script:tcp+= [pscustomobject]@{Name='WSD-original';PrinterHostAddress='192.168.50.12';PortNumber=9100;Protocol=1}
Expect-Block { Set-EpsonNetwork $network } 'outro endereço'
Reset-Fixture
$script:setFail=$true
Expect-Block { Set-EpsonNetwork $network } '0x000007d1'
Confirm-Test ($script:queues[1].PortName -eq 'WSD-original' -and $script:setCount -eq 2) 'reverte alteração parcial do Windows'
Reset-Fixture
$script:queues=@()
$null=Set-EpsonNetwork $network
Confirm-Test ($script:queues.Count -eq 1 -and $script:queues[0].DriverName -eq $modelDriver) 'instalação em PC sem impressoras'
Reset-Fixture
$script:wpp=$true
Expect-Block { Set-EpsonNetwork $network } 'IPP paralela'
$script:queues=@()
$null=Set-EpsonNetwork $network
Confirm-Test ($script:queues.Count -eq 1 -and $script:queues[0].DriverName -eq 'Microsoft IPP Class Driver' -and $script:ippSet -eq "http://$($Ip):631/ipp/print" -and $script:tcp.Count -eq 0) 'WPP usa IPP, sem porta RAW'
Confirm-Test ([DoctorTests]::ValidAddress($Ip)) 'aceita IP da LAN'
foreach($invalid in @('127.0.0.1','1.1.1.1','invalid','192.168.50.10;','192.168.0.255','10.0.0.0','127.1')) {Confirm-Test (-not [DoctorTests]::ValidAddress($invalid)) "rejeita $invalid"}
$payload=[Text.Encoding]::ASCII.GetString([DoctorTests]::NetworkPage($Ip))
Confirm-Test ($payload.StartsWith('%!PS') -and ([regex]::Matches($payload,'showpage')).Count -eq 1 -and $payload.Contains($Ip)) 'página de rede única em PostScript'
$bytes=[byte[]]@(1,1,0,0,0,0,0,1,4,65,0,22)+[Text.Encoding]::ASCII.GetBytes('printer-make-and-model')+[byte[]]@(0,19)+[Text.Encoding]::ASCII.GetBytes('EPSON WF-M5899 test')+[byte[]]@(3)
$stream=[System.IO.MemoryStream]::new([byte[]]$bytes)
Confirm-Test ([DoctorTests]::ParseModel($stream) -eq 'EPSON WF-M5899 test') 'identificação IPP'
$stream.Dispose()
function Get-LocalMonitor { 'localspl.dll' }
function Show-SpoolAccess { }
function Test-Virtual { '[PDF] OK, simulado' }
function Show-Events { }
function Get-PrinterDriver { [pscustomobject]@{ Name='Microsoft Print To PDF' } }
Reset-Fixture
$script:queues=@()
$null=Repair-Windows
Confirm-Test ($script:tcp.Count -eq 1 -and $script:tcp[0].Name -eq 'PORTPROMPT:' -and $script:queues[0].Name -eq 'Microsoft Print to PDF') 'porta e fila PDF ausentes'
$null=Repair-Windows
Confirm-Test ($script:tcp.Count -eq 1 -and $script:queues.Count -eq 1 -and $script:setCount -eq 0) 'preserva a fila PDF já configurada'
$script:queues[0].DriverName='Outro driver'
Expect-Block {Repair-Windows} 'driver inesperado'
function Get-LocalMonitor { 'terceiro.dll' }
Expect-Block {Repair-Windows} 'exige análise'
Reset-Fixture
$ExpectedHost=''
Expect-Block { Set-EpsonNetwork $network } 'sem identificação'
$ExpectedHost='EPSONOUTRA'
Expect-Block { Set-EpsonNetwork $network } 'sem identificação'
Confirm-Test ([Engine]::ValidHost('EPSONTEST')) 'nome de dispositivo válido'
Confirm-Test (-not [Engine]::ValidHost('EPSON*')) 'nome sem curinga'
"Total $script:count testes OK"
