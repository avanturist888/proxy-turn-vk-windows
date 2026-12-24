<#
.SYNOPSIS
  Установка WDTT: запуск без запроса UAC и консольная команда `wdtt`.

.DESCRIPTION
  Туннелю нужны права администратора (адаптер, маршруты, DNS). Вместо
  запроса UAC при каждом запуске скрипт один раз:
    - копирует wdtt.exe в Program Files (обычный процесс не может его
      подменить — иначе задача с наивысшими правами стала бы обходом UAC);
    - регистрирует задачу планировщика «WDTT» с наивысшими правами: обычный
      запуск wdtt.exe передаёт ей работу и UAC не спрашивает;
    - регистрирует страховочную задачу «WDTT-RestoreDNS-AtStartup» (от SYSTEM
      при запуске Windows): возвращает DNS, если после аварийного завершения
      или перезагрузки на адаптере остался 127.0.0.1;
    - кладёт консольную утилиту в <папка>\cli\wdtt.exe и добавляет эту папку
      в PATH пользователя: `wdtt status`, `wdtt switch`, `wdtt check` …;
    - создаёт ярлыки в меню «Пуск» и на рабочем столе.

  Повторный запуск обновляет установку (в том числе пока приложение работает:
  занятый файл переименовывается и заменяется, новая версия начнёт работать
  после перезапуска приложения или с ключом -Switch).

.PARAMETER Source
  Папка сборки: wdtt.exe и cli\wdtt.exe (по умолчанию ..\build\bin).

.PARAMETER Switch
  После установки остановить запущенный WDTT, запустить установленный и
  подключиться к последнему серверу. Связь пропадёт на время переподключения.

.PARAMETER ReplaceOld
  Путь к прежней копии wdtt.exe (например, на рабочем столе): она уносится в
  %LOCALAPPDATA%\wdtt\old, а на её месте появляется ярлык.

.PARAMETER AutoStart
  Включить автозапуск после входа в Windows с подключением к последнему
  серверу (wdtt.exe --connect).

.PARAMETER Uninstall
  Удалить задачу, ярлыки, запись в PATH и папку установки.

.PARAMETER InPlace
  Файлы уже лежат в InstallDir (их положил установщик setup.exe): не
  копировать, только зарегистрировать задачу, PATH, ярлыки, автозапуск.

.PARAMETER KeepFiles
  С -Uninstall: папку установки не удалять (это сделает деинсталлятор).

.PARAMETER Launch
  После установки запустить приложение (без ожидания подключения).
#>
param(
    [string]$Source = (Join-Path $PSScriptRoot '..\build\bin'),
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'WDTT'),
    [switch]$Switch,
    [string]$ReplaceOld,
    [switch]$AutoStart,
    [switch]$Uninstall,
    [switch]$InPlace,
    [switch]$KeepFiles,
    [switch]$Launch
)
$ErrorActionPreference = 'Stop'

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$isAdmin = ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    # Перезапуск себя с правами администратора (один запрос UAC).
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    foreach ($kv in $PSBoundParameters.GetEnumerator()) {
        if ($kv.Value -is [System.Management.Automation.SwitchParameter]) {
            if ($kv.Value.IsPresent) { $argList += "-$($kv.Key)" }
        } else {
            $argList += "-$($kv.Key)"; $argList += "`"$($kv.Value)`""
        }
    }
    $p = Start-Process powershell.exe -Verb RunAs -ArgumentList $argList -Wait -PassThru
    exit $p.ExitCode
}

$taskName = 'WDTT'
$restoreDnsTaskName = 'WDTT-RestoreDNS-AtStartup'
$cliDir = Join-Path $InstallDir 'cli'
$guiExe = Join-Path $InstallDir 'wdtt.exe'
$cliExe = Join-Path $cliDir 'wdtt.exe'
$programDataWdtt = Join-Path $env:ProgramData 'WDTT'
$systemRestoreDir = Join-Path $programDataWdtt 'bin'
$systemRestoreCliExe = Join-Path $systemRestoreDir 'wdtt.exe'
$startMenuLnk = Join-Path ([Environment]::GetFolderPath('Programs')) 'WDTT.lnk'
$desktopLnk = Join-Path ([Environment]::GetFolderPath('Desktop')) 'WDTT.lnk'
$logPath = Join-Path $env:TEMP 'wdtt-install.log'
Start-Transcript -Path $logPath -Force | Out-Null

function Set-UserPath([string]$dir, [bool]$present) {
    $cur = [Environment]::GetEnvironmentVariable('Path', 'User')
    $parts = @($cur -split ';' | Where-Object { $_ -and ($_.TrimEnd('\') -ne $dir.TrimEnd('\')) })
    if ($present) { $parts += $dir }
    [Environment]::SetEnvironmentVariable('Path', ($parts -join ';'), 'User')
}

function New-Shortcut([string]$path, [string]$target) {
    $sh = New-Object -ComObject WScript.Shell
    $lnk = $sh.CreateShortcut($path)
    $lnk.TargetPath = $target
    $lnk.WorkingDirectory = Split-Path $target
    $lnk.IconLocation = "$target,0"
    $lnk.Description = 'WDTT'
    $lnk.Save()
}

# Копирует файл, даже если цель сейчас запущена: занятый exe нельзя
# перезаписать, но можно переименовать.
function Install-File([string]$src, [string]$dst) {
    if (Test-Path $dst) {
        try { Remove-Item $dst -Force }
        catch { Rename-Item $dst ("{0}.old-{1}" -f (Split-Path $dst -Leaf), (Get-Date -Format 'yyyyMMdd-HHmmss')) -Force }
    }
    Copy-Item $src $dst -Force
}

# Флаг совместимости «Запускать от имени администратора» больше не нужен:
# с ним каждый запуск снова спрашивал бы UAC.
function Remove-RunAsAdminFlags {
    $key = 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers'
    if (-not (Test-Path $key)) { return }
    $props = (Get-ItemProperty $key).PSObject.Properties | Where-Object { $_.Name -like '*\wdtt.exe' }
    foreach ($p in $props) {
        $rest = (($p.Value -split ' ') | Where-Object { $_ -and $_ -ne 'RUNASADMIN' -and $_ -ne '~' })
        if ($rest) { Set-ItemProperty $key -Name $p.Name -Value ('~ ' + ($rest -join ' ')) }
        else { Remove-ItemProperty $key -Name $p.Name }
        Write-Host "Снят флаг «от имени администратора»: $($p.Name)"
    }
}

function Get-OtherWdtt {
    Get-CimInstance Win32_Process -Filter "Name='wdtt.exe'" |
        Where-Object { $_.ExecutablePath -and ($_.ExecutablePath -notlike "$cliDir\*") -and ($_.ExecutablePath -notlike "$systemRestoreDir\*") }
}

$trustedAdminSids = @(
    'S-1-5-18', # NT AUTHORITY\SYSTEM
    'S-1-5-32-544', # BUILTIN\Administrators
    'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464' # NT SERVICE\TrustedInstaller
)
# Точная битовая маска прав записи/удаления/смены прав (без READ_CONTROL и SYNCHRONIZE):
# WriteData(0x2) | AppendData(0x4) | WriteEA(0x10) | DeleteChild(0x40) | WriteAttributes(0x100) |
# Delete(0x10000) | WriteDac(0x40000) | WriteOwner(0x80000) | GenericAll(0x10000000) | GenericWrite(0x40000000).
$writeModifyRightsMask = 0x500D0156
$adminOnlyDirSddl = 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)'
$adminOnlyFileSddl = 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)'

function Test-NoReparsePointOnPath([string]$path, [string]$stopAt) {
    $cur = [System.IO.Path]::GetFullPath($path).TrimEnd('\')
    $stop = [System.IO.Path]::GetFullPath($stopAt).TrimEnd('\')
    while ($cur.Length -ge $stop.Length) {
        if (Test-Path -LiteralPath $cur) {
            $attr = (Get-Item -LiteralPath $cur -Force).Attributes
            if ($attr -band [System.IO.FileAttributes]::ReparsePoint) {
                return $false
            }
        }
        if ($cur.Equals($stop, [System.StringComparison]::OrdinalIgnoreCase)) { break }
        $parent = Split-Path -Path $cur -Parent
        if (-not $parent -or $parent -eq $cur) { break }
        $cur = $parent.TrimEnd('\')
    }
    return $true
}

# Проверяет, что сам объект и каждый каталог на пути до $stopAt:
#   - не содержат symlink/junction (ReparsePoint);
#   - принадлежат SYSTEM, Administrators или TrustedInstaller;
#   - не выдают прав записи/удаления/смены ACL никому вне этого списка.
function Test-TrustedAdminPath([string]$path, [string]$stopAt) {
    $cur = [System.IO.Path]::GetFullPath($path).TrimEnd('\')
    $stop = [System.IO.Path]::GetFullPath($stopAt).TrimEnd('\')
    if (-not $cur.StartsWith($stop + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
        return $false
    }
    if (-not (Test-Path -LiteralPath $cur)) {
        return $false
    }
    while ($cur.Length -gt $stop.Length) {
        $item = Get-Item -LiteralPath $cur -Force -ErrorAction Stop
        if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
            return $false
        }
        $acl = if ($item.PSIsContainer) {
            [System.IO.Directory]::GetAccessControl($cur)
        } else {
            [System.IO.File]::GetAccessControl($cur)
        }
        $ownerSid = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
        if ($trustedAdminSids -notcontains $ownerSid) {
            return $false
        }
        $rules = $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
        foreach ($rule in $rules) {
            if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) {
                continue
            }
            $sid = $rule.IdentityReference.Value
            if ($trustedAdminSids -contains $sid) {
                continue
            }
            # CREATOR OWNER (S-1-3-0) с InheritOnly — штатная запись Program Files,
            # не дающая прав на сам каталог (новые файлы может создавать только тот,
            # у кого уже есть право записи в каталог).
            if ($sid -eq 'S-1-3-0' -and (($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0)) {
                continue
            }
            $rights = [int]$rule.FileSystemRights
            if (($rights -band $writeModifyRightsMask) -ne 0) {
                return $false
            }
        }
        $parent = Split-Path -Path $cur -Parent
        if (-not $parent -or $parent -eq $cur) { break }
        $cur = $parent.TrimEnd('\')
    }
    return $true
}

# Возвращает корень Program Files, внутри которого лежит $path (иначе $null).
function Get-ProgramFilesRoot([string]$path) {
    $full = [System.IO.Path]::GetFullPath($path).TrimEnd('\')
    $roots = @($env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { $_ } | ForEach-Object {
        [System.IO.Path]::GetFullPath($_).TrimEnd('\')
    }
    foreach ($root in $roots) {
        if ($full.StartsWith($root + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
            return $root
        }
    }
    return $null
}

function Set-AdminOnlyDirectoryAcl([string]$dirPath) {
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetSecurityDescriptorSddlForm($adminOnlyDirSddl)
    [System.IO.Directory]::SetAccessControl($dirPath, $acl)
}

function Remove-SystemRestoreCli {
    $programDataRoot = [System.IO.Path]::GetFullPath($env:ProgramData).TrimEnd('\')
    if (-not (Test-TrustedAdminPath $systemRestoreDir $programDataRoot)) {
        return
    }
    if (Test-TrustedAdminPath $systemRestoreCliExe $programDataRoot) {
        Remove-Item -LiteralPath $systemRestoreCliExe -Force -ErrorAction SilentlyContinue
    }
    Get-ChildItem -LiteralPath $systemRestoreDir -Filter 'wdtt.exe.old-*' -File -ErrorAction SilentlyContinue |
        Where-Object { -not ($_.Attributes -band [System.IO.FileAttributes]::ReparsePoint) } |
        ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue }
    # Удаляем каталог bin только если он пуст (без -Recurse).
    if (@(Get-ChildItem -LiteralPath $systemRestoreDir -Force -ErrorAction SilentlyContinue).Count -eq 0) {
        Remove-Item -LiteralPath $systemRestoreDir -Force -ErrorAction SilentlyContinue
    }
}

# Задача SYSTEM и деинсталлятор должны запускать CLI только из доверенного
# admin-only каталога: при установке в защищённый Program Files берём $cliExe,
# иначе кладём копию в защищённый %ProgramData%\WDTT\bin\wdtt.exe.
function Resolve-SystemRestoreCli([string]$sourceCli) {
    $pfRoot = Get-ProgramFilesRoot $sourceCli
    if ($pfRoot -and (Test-TrustedAdminPath $sourceCli $pfRoot)) {
        Remove-SystemRestoreCli
        return $sourceCli
    }
    $programDataRoot = [System.IO.Path]::GetFullPath($env:ProgramData).TrimEnd('\')
    if (-not (Test-NoReparsePointOnPath $systemRestoreDir $programDataRoot)) {
        throw "Небезопасный путь (reparse point): $systemRestoreDir"
    }
    New-Item -ItemType Directory -Force -Path $programDataWdtt | Out-Null
    Set-AdminOnlyDirectoryAcl $programDataWdtt
    New-Item -ItemType Directory -Force -Path $systemRestoreDir | Out-Null
    Set-AdminOnlyDirectoryAcl $systemRestoreDir
    Install-File $sourceCli $systemRestoreCliExe
    $fileAcl = New-Object System.Security.AccessControl.FileSecurity
    $fileAcl.SetSecurityDescriptorSddlForm($adminOnlyFileSddl)
    [System.IO.File]::SetAccessControl($systemRestoreCliExe, $fileAcl)
    if (-not (Test-TrustedAdminPath $systemRestoreCliExe $programDataRoot)) {
        throw "Не удалось подтвердить admin-only права на $systemRestoreCliExe"
    }
    Write-Host "Копия CLI для задачи SYSTEM установлена в $systemRestoreCliExe"
    return $systemRestoreCliExe
}

function Find-TrustedUninstallCli {
    $programDataRoot = [System.IO.Path]::GetFullPath($env:ProgramData).TrimEnd('\')
    if (Test-TrustedAdminPath $systemRestoreCliExe $programDataRoot) {
        return $systemRestoreCliExe
    }
    $pfRoot = Get-ProgramFilesRoot $cliExe
    if ($pfRoot -and (Test-TrustedAdminPath $cliExe $pfRoot)) {
        return $cliExe
    }
    return $null
}

# Закрывает запущенный WDTT. Сначала просит его выйти самому (`wdtt quit` ждёт,
# пока снимутся туннель, маршруты и DNS). Утилита могла и быстро вернуть ошибку,
# пока приложение ещё завершается, поэтому принудительно снимает процесс, только
# если он остался спустя $GraceSeconds от начала.
function Stop-RunningWdttAndWait([string]$quitCli, [int]$GraceSeconds = 25) {
    $procs = @(Get-OtherWdtt)
    if ($procs.Count -gt 0) {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        if ($quitCli -and (Test-Path -LiteralPath $quitCli)) {
            Write-Host 'Закрываю запущенный WDTT…'
            # Out-Host: вывод утилиты не должен попасть в результат функции.
            try {
                & $quitCli quit | Out-Host
                # Код 2 — прежняя утилита без команды quit: хотя бы отключаем туннель.
                # Её stop мог вернуться до конца снятия — ожидание ниже нужно и тут.
                if ($LASTEXITCODE -eq 2) { & $quitCli stop | Out-Host }
            } catch { Write-Host "wdtt quit: $_" }
            $procs = @(Get-OtherWdtt)
        }
        while ($procs.Count -gt 0 -and $sw.Elapsed.TotalSeconds -lt $GraceSeconds) {
            Start-Sleep -Milliseconds 500
            $procs = @(Get-OtherWdtt)
        }
    }
    foreach ($p in $procs) {
        Write-Host "Останавливаю принудительно $($p.ExecutablePath) (PID $($p.ProcessId))"
        Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
    }
    if ($procs.Count -gt 0) {
        $deadline = (Get-Date).AddSeconds(5)
        while ((Get-Date) -lt $deadline) {
            if (@(Get-OtherWdtt).Count -eq 0) { return $true }
            Start-Sleep -Milliseconds 200
        }
        return (@(Get-OtherWdtt).Count -eq 0)
    }
    return $true
}

if ($Uninstall) {
    # Права администратора — только доверенной утилите.
    if (-not (Stop-RunningWdttAndWait (Find-TrustedUninstallCli))) {
        Write-Host 'ОШИБКА: не удалось остановить запущенный процесс WDTT. Закройте его вручную и повторите удаление.'
        Stop-Transcript | Out-Null
        exit 1
    }
    # До удаления задач и файлов возвращаем DNS по резервной копии, если
    # приложение было принудительно закрыто при активном туннеле.
    $uninstallCli = Find-TrustedUninstallCli
    $backupFile = Join-Path $programDataWdtt 'dns_backup.json'
    if ($uninstallCli) {
        & $uninstallCli restore-dns --backup-only
        if ($LASTEXITCODE -ne 0) {
            Write-Host "ОШИБКА: не удалось вернуть настройки DNS (код $LASTEXITCODE). Удаление прервано, задача восстановления оставлена."
            Stop-Transcript | Out-Null
            exit 1
        }
        if (Test-Path -LiteralPath $backupFile) {
            Write-Host "ОШИБКА: после восстановления осталась резервная копия DNS ($backupFile). Удаление прервано, задача восстановления оставлена."
            Stop-Transcript | Out-Null
            exit 1
        }
    } elseif (Test-Path -LiteralPath $backupFile) {
        Write-Host "ОШИБКА: найдена невосстановленная резервная копия DNS ($backupFile), но доверенная утилита CLI не найдена. Удаление прервано."
        Stop-Transcript | Out-Null
        exit 1
    }
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $restoreDnsTaskName -Confirm:$false -ErrorAction SilentlyContinue
    Set-UserPath $cliDir $false
    Remove-Item $startMenuLnk, $desktopLnk -Force -ErrorAction SilentlyContinue
    Remove-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name WDTT -ErrorAction SilentlyContinue
    Remove-SystemRestoreCli
    if (-not $KeepFiles) { Remove-Item $InstallDir -Recurse -Force -ErrorAction SilentlyContinue }
    Write-Host 'WDTT удалён (настройки и профили в %APPDATA%\wdtt оставлены).'
    Stop-Transcript | Out-Null
    exit 0
}

# 1. Файлы.
if ($InPlace) {
    foreach ($f in $guiExe, $cliExe) {
        if (-not (Test-Path $f)) { throw "Нет файла установки: $f" }
    }
} else {
    $srcGui = Join-Path $Source 'wdtt.exe'
    $srcCli = Join-Path $Source 'cli\wdtt.exe'
    foreach ($f in $srcGui, $srcCli) {
        if (-not (Test-Path $f)) { throw "Нет файла сборки: $f" }
    }
    New-Item -ItemType Directory -Force -Path $cliDir | Out-Null
    Get-ChildItem $InstallDir, $cliDir -Filter '*.old-*' -ErrorAction SilentlyContinue |
        ForEach-Object { Remove-Item $_.FullName -Force -ErrorAction SilentlyContinue }
    Install-File $srcGui $guiExe
    Install-File $srcCli $cliExe
}
Write-Host "Установлено в $InstallDir"

# 2. Задача планировщика: запуск с наивысшими правами без UAC, в сеансе
#    пользователя (окно, трей, капча). Без ограничения времени работы
#    (по умолчанию задачу снимают через 72 часа), не останавливать на
#    батарее, повышенный приоритет (Priority=3, ABOVE_NORMAL_PRIORITY_CLASS —
#    по умолчанию планировщик ставит 7 BelowNormal, из-за чего фоновые сборки
#    могут вытеснять VPN и локальный DNS).
$action = New-ScheduledTaskAction -Execute $guiExe -WorkingDirectory $InstallDir
$principal = New-ScheduledTaskPrincipal -UserId $identity.Name -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -Priority 3 -StartWhenAvailable
Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Settings $settings `
    -Description 'WDTT: запуск туннеля с правами администратора без запроса UAC' -Force | Out-Null
Write-Host "Задача планировщика «$taskName» зарегистрирована"

# 2b. Страховочная задача на старте Windows: если при аварийном завершении
#     или перезагрузке на адаптере остался подменённый DNS (127.0.0.1),
#     cli\wdtt.exe restore-dns --backup-only вернёт его до входа пользователя,
#     не затрагивая сторонние локальные DNS-резолверы без резервной копии.
$restoreCliExe = Resolve-SystemRestoreCli $cliExe
$restoreAction = New-ScheduledTaskAction -Execute $restoreCliExe -Argument 'restore-dns --backup-only' -WorkingDirectory (Split-Path $restoreCliExe)
$restoreTrigger = New-ScheduledTaskTrigger -AtStartup
$restorePrincipal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$restoreSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit (New-TimeSpan -Minutes 5) -MultipleInstances IgnoreNew -StartWhenAvailable
Register-ScheduledTask -TaskName $restoreDnsTaskName -Action $restoreAction -Trigger $restoreTrigger `
    -Principal $restorePrincipal -Settings $restoreSettings `
    -Description 'WDTT: восстановление DNS по резервной копии при запуске Windows' -Force | Out-Null
Write-Host "Задача планировщика «$restoreDnsTaskName» зарегистрирована ($restoreCliExe)"

# 3. Консольная команда.
Set-UserPath $cliDir $true
Write-Host "Команда wdtt: $cliExe (в PATH; работает в новых окнах консоли)"

# 4. Ярлыки и старые копии.
New-Shortcut $startMenuLnk $guiExe
if ($ReplaceOld -and (Test-Path $ReplaceOld) -and ((Resolve-Path $ReplaceOld).Path -ne $guiExe)) {
    $oldDir = Join-Path $env:LOCALAPPDATA 'wdtt\old'
    New-Item -ItemType Directory -Force -Path $oldDir | Out-Null
    $dest = Join-Path $oldDir ("wdtt-{0}.exe" -f (Get-Date (Get-Item $ReplaceOld).LastWriteTime -Format 'yyyy-MM-dd'))
    Move-Item $ReplaceOld $dest -Force
    Write-Host "Прежняя копия перенесена: $dest"
}
New-Shortcut $desktopLnk $guiExe
Remove-RunAsAdminFlags

# Автозапуск (если включён) — на установленную копию.
$runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
if ($AutoStart -or (Get-ItemProperty $runKey -ErrorAction SilentlyContinue).WDTT) {
    if (-not (Test-Path $runKey)) { New-Item -Path $runKey -Force | Out-Null }  # на чистом профиле ключа может не быть
    Set-ItemProperty $runKey -Name WDTT -Value "`"$guiExe`" --connect"
    Write-Host 'Автозапуск: установленная копия, с подключением'
}

# 5. Переход на установленную копию.
if ($Switch) {
    if (-not (Stop-RunningWdttAndWait $cliExe)) {
        throw 'Не удалось остановить запущенный WDTT. Закройте его вручную и повторите.'
    }
    Start-Sleep -Seconds 3
    $cfg = Join-Path $env:APPDATA 'wdtt'
    New-Item -ItemType Directory -Force -Path $cfg | Out-Null
    Set-Content -Path (Join-Path $cfg 'pending_connect') -Value '' -NoNewline
    Start-ScheduledTask -TaskName $taskName
    Write-Host 'Запущено, жду подключения (до 2 минут)…'
    $deadline = (Get-Date).AddMinutes(2)
    $ok = $false
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds 3
        & $cliExe status *> $null
        if ($LASTEXITCODE -eq 0) { $ok = $true; break }
    }
    & $cliExe status
    if (-not $ok) {
        Write-Host ''
        Write-Host 'Не подключилось. Последние строки лога:'
        & $cliExe logs 30
        Stop-Transcript | Out-Null
        exit 1
    }
}

if ($Launch -and -not $Switch) {
    Start-ScheduledTask -TaskName $taskName
    Write-Host 'Приложение запущено'
}

Write-Host ''
Write-Host 'Готово. Запуск — ярлык WDTT (без запроса UAC). В консоли: wdtt help'
Stop-Transcript | Out-Null
exit 0
