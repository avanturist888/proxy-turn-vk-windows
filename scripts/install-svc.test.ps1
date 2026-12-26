<#
  Проверка отката scripts\install-svc.ps1 на заглушках во временной папке.
  Служба, реестр, задачи планировщика и установленный WDTT не затрагиваются:
  из скрипта берутся только функции, а всё, что меняет систему, подменено.
  Права администратора не нужны. Запуск: powershell -File scripts\install-svc.test.ps1
  На 64-битной Windows проверка повторяется в 32-битном PowerShell: из такого
  скрипт может запустить установщик.
#>
$ErrorActionPreference = 'Stop'

$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'install-svc.ps1'), [ref]$null, [ref]$errors)
if ($errors) { throw "install-svc.ps1: $($errors -join '; ')" }
foreach ($fn in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
    . ([scriptblock]::Create($fn.Extent.Text))
}

# ── Заглушки системы (функции важнее одноимённых командлетов) ──
function Forbidden([string]$what) { throw "ТЕСТ: обращение к системе ($what)" }
function New-Service { Forbidden 'New-Service' }
function Set-ItemProperty { Forbidden 'Set-ItemProperty' }
function Invoke-CimMethod { Forbidden 'Invoke-CimMethod' }
function Get-CimInstance { Forbidden 'Get-CimInstance' }
function Get-Service { Forbidden 'Get-Service' }
function Start-ScheduledTask { $script:events += 'window' }
function Get-WdttService { if ($script:service) { [pscustomobject]@{ Status = $script:service } } }
function Get-ServiceCommand { $script:command }
function Set-ServiceCommand([string]$binPath) { $script:command = $binPath }
function Stop-WdttService { if ($script:service) { $script:service = 'Stopped' }; $script:events += 'stop' }
function Stop-WdttWindow { $script:events += 'close-window' }
function Start-Service { $script:service = 'Running'; $script:events += "start:$(Get-Content -LiteralPath $svcExe -Raw)" }
function Test-TunnelUp { $script:tunnelUp }
function Assert-DataDirAcl { }
function Assert-CliKnowsService([string]$exe) {
    if ((Get-Content -LiteralPath $exe -Raw) -like '*without svc*') { throw 'ТЕСТ: старая консоль' }
}
function Register-WdttService {
    if (-not $script:service) { $script:service = 'Stopped'; $script:serviceCreated = $true }
    $script:command = "`"$svcExe`""
}
function Wait-WdttService { if ($script:fail -eq 'start') { throw 'ТЕСТ: служба не ответила' } }
function Invoke-Native([string]$exe, [string[]]$arguments) {
    if ($exe -eq 'sc.exe') { $script:service = $null; $script:events += 'delete'; return }
    if ($exe -ne $svcExe) { Forbidden $exe }
    # Настоящая проверка новой версии может успеть переписать состояние.
    Set-Content -LiteralPath (Join-Path $dataDir 'update_state.json') -Value 'new state' -NoNewline
    if ($script:fail -eq 'selftest') { throw 'ТЕСТ: self-test не прошёл' }
}

# ── Обвязка ──
$root = Join-Path ([System.IO.Path]::GetTempPath()) "wdtt-install-test-$PID"
$serviceName, $taskName = 'WDTTService', 'WDTT'
$names = 'wdtt-svc.exe', 'cli\wdtt.exe', 'wdtt.exe', 'install-svc.ps1'
$InPlace = $Migrate = $AllowUnsignedUpdates = $NoStart = $DryRun = $false
$failures = 0

function Put([string]$dir, [string]$name, [string]$text) {
    $path = Join-Path $dir $name
    New-Item -ItemType Directory -Force -Path (Split-Path $path) | Out-Null
    [System.IO.File]::WriteAllText($path, $text)
}

function Check([bool]$ok, [string]$what) {
    if ($ok) { return }
    $script:failures++
    Write-Host "  ОШИБКА: $what" -ForegroundColor Red
}

# Содержимое папки установки: путь → SHA-256 (вместе с лишними файлами).
# Запущенный exe Windows удалить не даёт: он остаётся рядом как .old до
# следующей установки.
function Get-Snapshot {
    $list = Get-ChildItem -LiteralPath $InstallDir -Recurse -File -Force | Sort-Object FullName |
        Where-Object { -not ($script:busy -and $_.Name -like 'wdtt.exe.old-*') } |
        ForEach-Object { "$($_.FullName.Substring($InstallDir.Length)) $((Get-FileHash -LiteralPath $_.FullName).Hash)" }
    return ($list -join "`n")
}

# Case — чистая папка с прежней установкой; $setup портит условия, $verify
# сверяет итог. $true — установка должна сообщить об ошибке.
function Case([string]$name, [bool]$mustFail, [scriptblock]$setup, [scriptblock]$verify) {
    Write-Host "== $name"
    if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force }
    $script:InstallDir = Join-Path $root 'app'
    $script:Source = Join-Path $root 'build'
    $script:dataDir = Join-Path $root 'data'
    $script:UserAppData = Join-Path $root 'appdata'
    $script:svcExe = Join-Path $InstallDir 'wdtt-svc.exe'
    $script:cliExe = Join-Path $InstallDir 'cli\wdtt.exe'
    foreach ($n in $names) { Put $InstallDir $n "old $n"; Put $Source $n "new $n" }
    Put $dataDir 'update_state.json' 'old state'
    Put (Join-Path $UserAppData 'wdtt') 'keep' ''
    $script:service, $script:command = 'Running', "`"$svcExe`""
    $script:fail, $script:tunnelUp, $script:events, $script:lock = '', $false, @(), $null
    . $setup
    $script:before = Get-Snapshot
    $script:failed = $false
    try { Install-Wdtt 6>$null } catch { $script:failed = $true; $script:message = "$_" }
    finally { if ($script:lock) { $script:lock.Dispose() } }
    Check ($failed -eq $mustFail) "ошибка: $failed, ожидалось $mustFail ($message)"
    if ($mustFail) { Check ((Get-Snapshot) -eq $before) "файлы изменились:`n$(Get-Snapshot)`nбыло:`n$before" }
    . $verify
}

function Get-StateText { Get-Content -LiteralPath (Join-Path $dataDir 'update_state.json') -Raw }
$oldServiceIsBack = {
    Check ($service -eq 'Running') "служба: $service"
    Check ($events[-1] -eq 'start:old wdtt-svc.exe') "служба запущена не из прежнего файла: $events"
    Check ((Get-StateText) -eq 'old state') "состояние обновлений: $(Get-StateText)"
}

# Папка установки: только чтение путей, в самих папках ничего не меняется.
function Test-SafeDir([string]$dir) {
    $InstallDir = $dir
    try { Assert-SafeInstallDir; return $true } catch { return $false }
}
$bits = 8 * [IntPtr]::Size
Write-Host "== папка установки ($bits бит)"
$pf = if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }
Check (Test-SafeDir (Join-Path $pf 'WDTT')) "не принята $pf\WDTT"
Check (Test-SafeDir 'C:\Program Files\WDTT') 'не принята C:\Program Files\WDTT'
foreach ($bad in $pf, "$pf Evil\WDTT", 'C:\WDTT', $env:ProgramData, $env:TEMP) {
    Check (-not (Test-SafeDir $bad)) "принята $bad"
}

try {
    Case 'исправная сборка' $false { } {
        foreach ($n in $names) { Check ((Get-Content -LiteralPath (Join-Path $InstallDir $n) -Raw) -eq "new $n") "$n не обновлён" }
        Check (@(Get-ChildItem -LiteralPath $InstallDir -Recurse -File).Count -eq $names.Count) "лишние файлы:`n$(Get-Snapshot)"
        Check (@(Get-ChildItem -LiteralPath $InstallDir -Filter 'backup-*').Count -eq 0) 'копия не убрана'
        Check ($events[-1] -eq 'start:new wdtt-svc.exe') "$events"
    }
    Case 'новый файл не читается: копирование прервано на полпути' $true {
        $script:lock = [System.IO.File]::Open((Join-Path $Source 'wdtt.exe'), 'Open', 'Read', 'None')
    } $oldServiceIsBack
    Case 'прежний файл нельзя заменить' $true {
        $script:lock = [System.IO.File]::Open((Join-Path $InstallDir 'install-svc.ps1'), 'Open', 'Read', 'Read')
    } $oldServiceIsBack
    Case 'self-test новой версии не прошёл' $true { $script:fail = 'selftest' } $oldServiceIsBack
    Case 'новая служба не ответила' $true { $script:fail = 'start' } {
        . $oldServiceIsBack
        Check (($events -join ' ') -like '*start:new*stop start:old*') "порядок: $events"
    }
    Case 'прежняя служба стояла в другой папке' $true { $script:fail = 'start'; $script:command = '"C:\other\wdtt-svc.exe"' } {
        Check ($command -eq '"C:\other\wdtt-svc.exe"') "команда службы: $command"
    }
    Case 'остановленная служба остаётся остановленной' $true { $script:fail = 'selftest'; $script:service = 'Stopped' } {
        Check ($service -eq 'Stopped') "служба: $service"
    }
    Case 'первая установка службы поверх окна' $true {
        $script:fail, $script:service, $script:tunnelUp = 'start', $null, $true
        Remove-Item -LiteralPath $svcExe, (Join-Path $InstallDir 'install-svc.ps1')
    } {
        Check ($null -eq $service) 'служба не удалена'
        Check ($events[-1] -eq 'window') "окно не возвращено: $events"
        Check (Test-Path -LiteralPath (Join-Path $UserAppData 'wdtt\pending_connect')) 'нет просьбы подключиться'
    }
    Case 'консоль прежней сборки' $true { Put $Source 'cli\wdtt.exe' 'without svc' } {
        Check ($events.Count -eq 0) "работающую службу тронули: $events"
    }
    Case 'сборка без консоли' $true { Remove-Item -LiteralPath (Join-Path $Source 'cli\wdtt.exe') } {
        Check ($events.Count -eq 0) "работающую службу тронули: $events"
    }
    Case 'прежний exe запущен' $true {
        $script:fail = 'selftest'
        Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\ping.exe') -Destination $cliExe -Force
        $script:busy = Start-Process $cliExe -ArgumentList '-n', '60', '127.0.0.1' -WindowStyle Hidden -PassThru
    } {
        . $oldServiceIsBack
    }
} finally {
    if ($script:busy) { $script:busy.Kill(); $script:busy.WaitForExit() }
    if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue }
}

$wow64 = Join-Path $env:SystemRoot 'SysWOW64\WindowsPowerShell\v1.0\powershell.exe'
if ($bits -eq 64 -and (Test-Path -LiteralPath $wow64)) {
    & $wow64 -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath
    Check ($LASTEXITCODE -eq 0) "32-битный PowerShell: код $LASTEXITCODE"
}

if ($failures) { Write-Host "Не прошло проверок ($bits бит): $failures"; exit 1 }
Write-Host 'OK'
exit 0
