param([string]$Out=(Join-Path $PSScriptRoot '..\PrinterDoctor-Rede.exe'))
$ErrorActionPreference='Stop'
$compiler=Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$automation=Get-ChildItem "$env:windir\Microsoft.Net\assembly\GAC_MSIL\System.Management.Automation" -Recurse -Filter System.Management.Automation.dll | Where-Object FullName -match 'v4.0_3.0.0.0' | Select-Object -First 1
if (-not $automation) { throw 'Windows PowerShell 5.1 não encontrado.' }
$dest=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Out)
Push-Location $PSScriptRoot
try {
    $errs=$null
    [void][System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path Doctor.ps1).Path,[ref]$null,[ref]$errs)
    if ($errs) { throw $errs }
    & $compiler /nologo /target:winexe /platform:x64 /optimize+ /codepage:65001 /win32manifest:app.manifest /win32icon:printer.ico "/out:$dest" "/reference:$($automation.FullName)" /reference:System.Drawing.dll /reference:System.Windows.Forms.dll /resource:Doctor.ps1,Doctor.ps1 /resource:PCL6.sha256,PCL6.sha256 Engine.cs Tests.cs Main.cs
    if ($LASTEXITCODE) {throw 'Erro na compilação.'}
} finally { Pop-Location }
