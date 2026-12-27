<#
.SYNOPSIS
  Установка WDTT как службы Windows: туннель работает без окна и без UAC.

.DESCRIPTION
  Права администратора нужны один раз — самому скрипту. Он:
    - кладёт в Program Files wdtt-svc.exe и консоль cli\wdtt.exe той же
      сборки, а также окно wdtt.exe, если оно в ней есть;
    - готовит %ProgramData%\WDTT с доступом только для SYSTEM и
      администраторов: там служба хранит профили и версии обновлений;
    - по ключу -Migrate переносит профили и настройки из %APPDATA%\wdtt
      (источник не меняется, заменяемые файлы копируются в backup);
    - регистрирует службу WDTTService: отложенный автозапуск, перезапуск
      после сбоя через 5, 15 и 60 секунд;
    - запускает её и, если туннель до установки работал, подключает снова.

  Повторный запуск обновляет установку. Связь пропадает на время
  перезапуска. Прежние файлы на это время сохраняются в папке
  backup-<время>: если установка не удалась, они возвращаются все вместе, и
  прежний режим запускается снова.

.PARAMETER Source
  Папка сборки с wdtt-svc.exe и cli\wdtt.exe (по умолчанию — папка самого
  скрипта, если они лежат в ней, иначе ..\build\bin).

.PARAMETER InstallDir
  Папка установки, только внутри Program Files: служба работает от SYSTEM, и
  её файл не должен быть доступен на запись обычным программам.

.PARAMETER InPlace
  Файлы уже лежат в InstallDir (их положил установщик): не копировать.

.PARAMETER Migrate
  Перенести профили и настройки пользователя в службу (один раз).

.PARAMETER UserAppData
  Папка %APPDATA% (без \wdtt) пользователя, чьи настройки переносить. При
  повышении прав до другой учётной записи подставляется сама.

.PARAMETER AllowUnsignedUpdates
  Разрешить службе обновления без подписи Authenticode (проверка SHA-256
  остаётся). Без ключа неподписанные релизы отвергаются.

.PARAMETER NoStart
  Зарегистрировать службу, но не запускать.

.PARAMETER Uninstall
  Отключить туннель, вернуть DNS и удалить службу. Профили в
  %ProgramData%\WDTT, окно и консоль остаются.

.PARAMETER DryRun
  Показать, что будет сделано, ничего не меняя (права не нужны).
#>
param(
    [string]$Source = (Join-Path $PSScriptRoot '..\build\bin'),
    [string]$InstallDir = (Join-Path $(if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }) 'WDTT'),
    [switch]$InPlace,
    [switch]$Migrate,
    [string]$UserAppData = $env:APPDATA,
    [switch]$AllowUnsignedUpdates,
    [switch]$NoStart,
    [switch]$Uninstall,
    [switch]$DryRun
)
$ErrorActionPreference = 'Stop'

# При запуске Windows PowerShell 5.1 из-под pwsh 7 или 32-битного установщика
# (через Sysnative) унаследованный PSModulePath с модулями PowerShell 7 может
# ломать автозагрузку встроенных модулей 5.1. Ставим системные пути 5.1 первыми
# и возвращаем исходное значение при выходе.
$origPSModulePath = $env:PSModulePath
$psModulePathChanged = $false
if ($PSVersionTable.PSEdition -eq 'Desktop') {
    $sysMod = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\Modules'
    $pf64 = if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }
    $pfMod = Join-Path $pf64 'WindowsPowerShell\Modules'
    $rest = @()
    if ($env:PSModulePath) {
        $rest = @($env:PSModulePath -split ';' | Where-Object {
            $_ -and ($_ -notmatch '(?i)\\PowerShell\\([6-9]|Modules)(\\|$)') -and
                ($_ -ne $sysMod) -and ($_ -ne $pfMod)
        })
    }
    $env:PSModulePath = (@($sysMod, $pfMod) + $rest) -join ';'
    $psModulePathChanged = $true
}

$serviceName = 'WDTTService'
$taskName = 'WDTT'
$InstallDir = [System.IO.Path]::GetFullPath($InstallDir).TrimEnd('\')
$svcExe = Join-Path $InstallDir 'wdtt-svc.exe'
$guiExe = Join-Path $InstallDir 'wdtt.exe'
$cliExe = Join-Path $InstallDir 'cli\wdtt.exe'
$dataDir = Join-Path $env:ProgramData 'WDTT'
$dnsBackup = Join-Path $dataDir 'dns_backup.json'
if (-not $PSBoundParameters.ContainsKey('Source') -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'wdtt-svc.exe'))) {
    $Source = $PSScriptRoot
}
$Source = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Source).TrimEnd('\')
if ($Source -eq $InstallDir) { $InPlace = $true }

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$isAdmin = ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin -and -not $DryRun) {
    if ($env:WDTT_NO_ELEVATE -eq '1') {
        if ($psModulePathChanged) { $env:PSModulePath = $origPSModulePath }
        throw 'Нужны права администратора (WDTT_NO_ELEVATE=1 запрещает их запрашивать).'
    }
    $PSBoundParameters['UserAppData'] = $UserAppData
    $PSBoundParameters['Source'] = $Source # полный путь: у процесса с правами другая текущая папка
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    foreach ($kv in $PSBoundParameters.GetEnumerator()) {
        if ($kv.Value -is [System.Management.Automation.SwitchParameter]) {
            if ($kv.Value.IsPresent) { $argList += "-$($kv.Key)" }
        } else {
            $argList += "-$($kv.Key)"; $argList += "`"$($kv.Value)`""
        }
    }
    $p = Start-Process powershell.exe -Verb RunAs -ArgumentList $argList -Wait -PassThru
    if ($psModulePathChanged) { $env:PSModulePath = $origPSModulePath }
    exit $p.ExitCode
}

# Выполняет шаг или, с -DryRun, только называет его.
function Invoke-Step([string]$what, [scriptblock]$action) {
    if ($DryRun) { Write-Host "[DryRun] $what"; return }
    Write-Host $what
    & $action
}

function Invoke-Native([string]$exe, [string[]]$arguments) {
    # Out-Host: вывод программы не должен попасть в результат функции.
    & $exe @arguments | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "$(Split-Path $exe -Leaf) $($arguments -join ' '): код $LASTEXITCODE" }
}

function Get-WdttService { Get-Service -Name $serviceName -ErrorAction SilentlyContinue }

# Служба работает от SYSTEM: папка — внутри Program Files и без ссылок по пути.
function Assert-SafeInstallDir {
    # В 32-битном процессе ProgramFiles — это «Program Files (x86)», а настоящую
    # папку называет ProgramW6432.
    $root = @($env:ProgramW6432, $env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { $_ } |
        ForEach-Object { [System.IO.Path]::GetFullPath($_).TrimEnd('\') } |
        Where-Object { $InstallDir.StartsWith($_ + '\', [System.StringComparison]::OrdinalIgnoreCase) } |
        Select-Object -First 1
    if (-not $root) { throw "Папка установки должна быть внутри Program Files: $InstallDir" }
    $cur = $InstallDir
    while ($cur.Length -gt $root.Length) {
        if ((Test-Path -LiteralPath $cur) -and
            ((Get-Item -LiteralPath $cur -Force).Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
            throw "Небезопасный путь (ссылка): $cur"
        }
        $cur = Split-Path -Path $cur -Parent
    }
}

# Состав установки. Консоль обязательна: ею пользуются и скрипт, и человек, а
# консоль прежней сборки со службой говорить не умеет.
function Get-InstallFiles {
    foreach ($f in @('wdtt-svc.exe', $true), @('cli\wdtt.exe', $true), @('wdtt.exe', $false), @('install-svc.ps1', $false)) {
        [pscustomobject]@{
            Rel = $f[0]; Required = $f[1]
            Src = Join-Path $Source $f[0]; Dst = Join-Path $InstallDir $f[0]
        }
    }
}

function Get-Sha256Hex([string]$path) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $stream = [System.IO.File]::Open($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
    try {
        return ([System.BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-', '')
    } finally {
        $stream.Dispose()
        $sha.Dispose()
    }
}

function Test-SameFile([string]$a, [string]$b) {
    (Test-Path -LiteralPath $a) -and (Test-Path -LiteralPath $b) -and
        ((Get-Sha256Hex $a) -eq (Get-Sha256Hex $b))
}

# Старый файл уходит с места, только когда новый уже лежит рядом и проверен.
# Занятый exe нельзя перезаписать, но можно переименовать.
function Install-File([string]$src, [string]$dst) {
    $new = "$dst.new"
    New-Item -ItemType Directory -Force -Path (Split-Path $dst) | Out-Null
    try {
        Copy-Item -LiteralPath $src -Destination $new -Force
        if (-not (Test-SameFile $src $new)) { throw "Файл скопирован с ошибкой: $dst" }
        if (-not (Test-Path -LiteralPath $dst)) {
            Move-Item -LiteralPath $new -Destination $dst
            return
        }
        $old = '{0}.old-{1}' -f $dst, (Get-Date -Format 'yyyyMMdd-HHmmss-fff')
        Move-Item -LiteralPath $dst -Destination $old
        try { Move-Item -LiteralPath $new -Destination $dst }
        catch { Move-Item -LiteralPath $old -Destination $dst; throw }
        Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue # занятый останется до следующей установки
    } finally {
        if (Test-Path -LiteralPath $new) { Remove-Item -LiteralPath $new -Force -ErrorAction SilentlyContinue }
    }
}

# Убирает файлы, которые прошлая установка не смогла удалить: они были заняты.
function Remove-OldFiles {
    foreach ($f in Get-InstallFiles) {
        Get-ChildItem -Path "$($f.Dst).old-*" -File -ErrorAction SilentlyContinue |
            Remove-Item -Force -ErrorAction SilentlyContinue
    }
}

# Полная копия прежнего комплекта. Состояние обновлений и параметры службы
# держим в памяти: они лежат в закрытом каталоге, и в Program Files им не место.
function New-Backup {
    $dir = Join-Path $InstallDir ('backup-' + (Get-Date -Format 'yyyyMMdd-HHmmss-fff'))
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    try {
        $existed = @{}
        foreach ($f in Get-InstallFiles) {
            $existed[$f.Rel] = Test-Path -LiteralPath $f.Dst
            if (-not $existed[$f.Rel]) { continue }
            $copy = Join-Path $dir $f.Rel
            New-Item -ItemType Directory -Force -Path (Split-Path $copy) | Out-Null
            Copy-Item -LiteralPath $f.Dst -Destination $copy
            if (-not (Test-SameFile $f.Dst $copy)) { throw "Не удалось сохранить копию $($f.Dst)" }
        }
    } catch {
        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
        throw
    }
    return @{ Dir = $dir; Existed = $existed; State = @{} }
}

function Save-ServiceState($backup) {
    foreach ($name in 'update_state.json', 'service.json') {
        $path = Join-Path $dataDir $name
        $backup.State[$path] = if (Test-Path -LiteralPath $path) { [System.IO.File]::ReadAllBytes($path) } else { $null }
    }
}

# Возвращает прежний комплект целиком: файлы, состояние обновлений, параметры.
# Служба уже остановлена. Сбой на одном файле не мешает вернуть остальные.
function Restore-Backup($backup) {
    $failed = @()
    foreach ($f in Get-InstallFiles) {
        try {
            if ($backup.Existed[$f.Rel]) {
                $copy = Join-Path $backup.Dir $f.Rel
                if (-not (Test-SameFile $copy $f.Dst)) { Install-File $copy $f.Dst }
            } elseif (Test-Path -LiteralPath $f.Dst) {
                Remove-Item -LiteralPath $f.Dst -Force
            }
        } catch { $failed += "$($f.Dst): $_" }
    }
    foreach ($path in $backup.State.Keys) {
        try {
            if ($null -ne $backup.State[$path]) { [System.IO.File]::WriteAllBytes($path, $backup.State[$path]) }
            elseif (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force }
        } catch { $failed += "${path}: $_" }
    }
    if ($failed) { throw "Прежние файлы возвращены не полностью (копия — $($backup.Dir)): $($failed -join '; ')" }
    Remove-Item -LiteralPath $backup.Dir -Recurse -Force -ErrorAction SilentlyContinue
}

# Консоль, собранная до появления службы, команды svc не знает и выходит с
# кодом 2. Канал подставной: работающую службу проверка не касается.
function Assert-CliKnowsService([string]$exe) {
    $pipe = $env:WDTT_PIPE
    try {
        $env:WDTT_PIPE = "\\.\pipe\wdtt-install-probe-$PID"
        & $exe svc status *> $null
        $code = $LASTEXITCODE
    } finally { $env:WDTT_PIPE = $pipe }
    if ($code -ne 1) { throw "Консоль $exe не умеет работать со службой (код $code) — возьмите всю сборку целиком." }
}

# Проверки до остановки службы: с неполной или разнородной сборкой не начинаем.
function Assert-Build {
    foreach ($f in Get-InstallFiles) {
        $path = if ($InPlace) { $f.Dst } else { $f.Src }
        if ($f.Required -and -not (Test-Path -LiteralPath $path)) {
            if (-not $DryRun) { throw "Нет файла: $path" }
            Write-Host "[DryRun] ВНИМАНИЕ: нет файла $path"
        }
    }
    if (-not $DryRun) { Assert-CliKnowsService $(if ($InPlace) { $cliExe } else { Join-Path $Source 'cli\wdtt.exe' }) }
}

# Процессы окна (консольная утилита называется так же, но лежит в cli).
function Get-WdttWindow {
    Get-CimInstance Win32_Process -Filter "Name='wdtt.exe'" |
        Where-Object { $_.ExecutablePath -and ($_.ExecutablePath -notlike '*\cli\wdtt.exe') -and ($_.ExecutablePath -notlike "$dataDir\*") }
}

function Test-TunnelUp {
    if (-not (Test-Path -LiteralPath $cliExe)) { return $false }
    & $cliExe status *> $null
    return ($LASTEXITCODE -eq 0)
}

# Останавливает службу; она сама снимает туннель, маршруты и DNS (до 30 с).
function Stop-WdttService {
    $svc = Get-WdttService
    if (-not $svc -or $svc.Status -eq 'Stopped') { return }
    if ($svc.Status -ne 'StopPending') { $svc.Stop() }
    try { $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60)) }
    catch { throw 'Служба WDTT не остановилась за 60 секунд. Перезагрузите компьютер и повторите.' }
}

# Закрывает окно WDTT прежнего режима: у туннеля может быть только один хозяин.
function Stop-WdttWindow {
    if (@(Get-WdttWindow).Count -eq 0) { return }
    if (Test-Path -LiteralPath $cliExe) { & $cliExe quit | Out-Host }
    $deadline = (Get-Date).AddSeconds(30)
    while (@(Get-WdttWindow).Count -gt 0) {
        if ((Get-Date) -gt $deadline) { throw 'Приложение WDTT не закрылось. Закройте его и повторите установку.' }
        Start-Sleep -Milliseconds 500
    }
}

# Возвращает DNS, если после остановки остался подменённый.
function Restore-LeftDns {
    if (-not (Test-Path -LiteralPath $dnsBackup)) { return }
    if (Test-Path -LiteralPath $cliExe) { & $cliExe restore-dns --backup-only | Out-Host }
    if (Test-Path -LiteralPath $dnsBackup) {
        throw "Не удалось вернуть настройки DNS (осталась копия $dnsBackup). Повторите: wdtt restore-dns"
    }
}

# Get-Acl в pwsh, запущенном из Windows PowerShell, бывает сломан — берём .NET.
function Get-DirectoryAcl([string]$dir) {
    $ext = 'System.IO.FileSystemAclExtensions' -as [type]
    if ($ext) { return $ext::GetAccessControl([System.IO.DirectoryInfo]::new($dir)) }
    return [System.IO.Directory]::GetAccessControl($dir)
}

# Доступ к каталогу службы: наследование отключено, посторонних записей нет.
function Assert-DataDirAcl {
    foreach ($dir in $dataDir, (Join-Path $dataDir 'config'), (Join-Path $dataDir 'versions')) {
        $acl = Get-DirectoryAcl $dir
        if (-not $acl.AreAccessRulesProtected) { throw "Наследование прав не отключено: $dir" }
        foreach ($rule in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
            if ($rule.IdentityReference.Value -notin 'S-1-5-18', 'S-1-5-32-544') {
                throw "Лишний доступ к ${dir}: $($rule.IdentityReference.Value)"
            }
        }
    }
}

function Get-ServiceCommand { (Get-CimInstance Win32_Service -Filter "Name='$serviceName'").PathName }

function Set-ServiceCommand([string]$binPath) {
    $cim = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
    $r = Invoke-CimMethod -InputObject $cim -MethodName Change -Arguments @{ PathName = $binPath; StartName = 'LocalSystem' }
    if ($r.ReturnValue -ne 0) { throw "Не удалось изменить службу: код $($r.ReturnValue)" }
}

function Register-WdttService {
    $binPath = "`"$svcExe`""
    if (Get-WdttService) {
        Set-ServiceCommand $binPath
    } else {
        New-Service -Name $serviceName -BinaryPathName $binPath -DisplayName 'WDTT' -StartupType Automatic `
            -Description 'Туннель WDTT. Окно и команда wdtt управляют им без прав администратора.' | Out-Null
        $script:serviceCreated = $true
    }
    Invoke-Native 'sc.exe' @('config', $serviceName, 'start=', 'delayed-auto')
    Invoke-Native 'sc.exe' @('failure', $serviceName, 'reset=', '86400', 'actions=', 'restart/5000/restart/15000/restart/60000')
    # Перезапускать и после выхода с ошибкой, а не только после падения.
    Invoke-Native 'sc.exe' @('failureflag', $serviceName, '1')
    # Время на возврат DNS и маршрутов при выключении Windows (по умолчанию 10 с).
    Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$serviceName" -Name PreshutdownTimeout -Value 30000 -Type DWord
}

function Wait-WdttService {
    $deadline = (Get-Date).AddSeconds(60)
    while ((Get-Date) -lt $deadline) {
        & $cliExe svc status *> $null
        if ($LASTEXITCODE -eq 0) { return }
        Start-Sleep -Seconds 1
    }
    throw "Служба не ответила за 60 секунд (лог: $dataDir\supervisor.log)"
}

# Устанавливает комплект. При любой ошибке возвращает прежние файлы, затем
# прежний режим работы, и сообщает об ошибке вызвавшему.
function Install-Wdtt {
    Assert-Build
    $script:serviceCreated = $false
    $service = Get-WdttService
    $hadService = [bool]$service
    $wasRunning = $hadService -and $service.Status -ne 'Stopped'
    $oldCommand = if ($hadService) { Get-ServiceCommand } else { '' }
    $wasUp = $false
    $script:backup = $null
    if (-not $DryRun) { $wasUp = Test-TunnelUp }
    if (-not $InPlace) { Invoke-Step 'Сохраняю прежние файлы' { Remove-OldFiles; $script:backup = New-Backup } }
    $stopped = $false
    try {
        Invoke-Step 'Останавливаю прежнюю службу, если она есть' { Stop-WdttService }
        $stopped = $true
        # Окно поверх службы туннель не держит и может остаться открытым.
        if (-not $hadService) { Invoke-Step 'Закрываю окно WDTT, если оно держит туннель' { Stop-WdttWindow } }
        if (-not $InPlace) {
            if ($script:backup) { Save-ServiceState $script:backup }
            foreach ($f in Get-InstallFiles) {
                if ($DryRun -or (Test-Path -LiteralPath $f.Src)) {
                    Invoke-Step "Копирую $($f.Dst)" { Install-File $f.Src $f.Dst }
                }
            }
        }
        Invoke-Step "Готовлю $dataDir (доступ — SYSTEM и администраторы) и проверяю службу" {
            Invoke-Native $svcExe @('--self-test-only')
            Assert-DataDirAcl
        }
        if ($Migrate) {
            $from = Join-Path $UserAppData 'wdtt'
            Invoke-Step "Переношу профили и настройки из $from" { Invoke-Native $svcExe @('--migrate-from', $from) }
        }
        if ($AllowUnsignedUpdates) {
            Invoke-Step 'Разрешаю обновления без подписи Authenticode' {
                [System.IO.File]::WriteAllText((Join-Path $dataDir 'service.json'), '{"allow_unsigned_updates": true}')
            }
        }
        Invoke-Step "Регистрирую службу $serviceName (отложенный автозапуск, перезапуск после сбоя 5/15/60 с)" { Register-WdttService }
        if (-not $NoStart) {
            Invoke-Step 'Запускаю службу' {
                Start-Service -Name $serviceName
                Wait-WdttService
            }
        }
    } catch {
        $reason = $_
        Write-Host "ОШИБКА: $reason"
        Write-Host 'Возвращаю прежнюю версию…'
        # Каждый шаг — сам по себе: без связи пользователь не должен остаться.
        $undo = {
            param([scriptblock]$step)
            try { & $step } catch { Write-Host "Вернуть прежний режим полностью не удалось: $_" }
        }
        if ($stopped) {
            & $undo { Stop-WdttService }
            if ($script:serviceCreated) { & $undo { Invoke-Native 'sc.exe' @('delete', $serviceName) } }
            if ($script:backup) { & $undo { Restore-Backup $script:backup } }
        } elseif ($script:backup) {
            Remove-Item -LiteralPath $script:backup.Dir -Recurse -Force -ErrorAction SilentlyContinue
        }
        if ($hadService) {
            & $undo { if ((Get-ServiceCommand) -ne $oldCommand) { Set-ServiceCommand $oldCommand } }
            if ($wasRunning) { & $undo { Start-Service -Name $serviceName; Write-Host 'Прежняя служба запущена снова.' } }
        } elseif ($wasUp) {
            & $undo {
                Set-Content -LiteralPath (Join-Path $UserAppData 'wdtt\pending_connect') -Value '' -NoNewline
                Start-ScheduledTask -TaskName $taskName
                Write-Host 'Окно WDTT прежнего режима запущено снова и подключается.'
            }
        }
        throw $reason
    }
    if ($script:backup) { Remove-Item -LiteralPath $script:backup.Dir -Recurse -Force -ErrorAction SilentlyContinue }
    if (-not $NoStart -and $wasUp -and -not (Test-TunnelUp)) {
        Invoke-Step 'Подключаю туннель, как было до установки' {
            & $cliExe start | Out-Host
            if ($LASTEXITCODE -ne 0) { Write-Host 'ВНИМАНИЕ: туннель не поднялся, служба продолжит попытки. Проверьте: wdtt check' }
        }
    }
}

$svcLogPath = Join-Path $env:TEMP 'wdtt-install-svc.log'
$transcriptStarted = $false
if (-not $DryRun) {
    try {
        Start-Transcript -Path $svcLogPath -Force | Out-Null
        $transcriptStarted = $true
    } catch { }
}
function Restore-SvcEnv {
    if ($script:transcriptStarted) {
        try { Stop-Transcript | Out-Null } catch { }
        $script:transcriptStarted = $false
    }
    if ($script:psModulePathChanged) {
        $env:PSModulePath = $script:origPSModulePath
        $script:psModulePathChanged = $false
    }
}

if ($Uninstall) {
    try {
        if (-not (Get-WdttService) -and -not $DryRun) { Write-Host 'Служба WDTT не установлена.'; exit 0 }
        Assert-SafeInstallDir
        Invoke-Step 'Отключаю туннель (wdtt stop)' {
            # Не ответила — не беда: остановка службы снимает туннель сама.
            if ((Get-WdttService).Status -eq 'Running' -and (Test-Path -LiteralPath $cliExe)) { & $cliExe stop | Out-Host }
        }
        Invoke-Step "Останавливаю службу $serviceName" { Stop-WdttService }
        Invoke-Step 'Проверяю, что DNS возвращён' { Restore-LeftDns }
        Invoke-Step "Удаляю службу $serviceName" { Invoke-Native 'sc.exe' @('delete', $serviceName) }
        Invoke-Step "Удаляю $svcExe" { Remove-Item -LiteralPath $svcExe -Force -ErrorAction SilentlyContinue }
        if ($DryRun) { Write-Host '[DryRun] Ничего не изменено.'; exit 0 }
        Write-Host "Готово. Профили службы оставлены в $dataDir."
        exit 0
    } finally {
        Restore-SvcEnv
    }
}

try {
    Assert-SafeInstallDir
    Install-Wdtt
} catch {
    Write-Host "Установка не выполнена: $_"
    Restore-SvcEnv
    exit 1
}

if ($DryRun) { Write-Host '[DryRun] Ничего не изменено.'; Restore-SvcEnv; exit 0 }
Write-Host ''
Write-Host 'Готово. Окно WDTT и команда wdtt работают через службу без прав администратора.'
Write-Host 'Проверка: wdtt svc status'
Restore-SvcEnv
exit 0
