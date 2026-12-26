; Установщик WDTT для Windows (NSIS 3, Unicode).
;
; Собирается в CI (release.yml):
;   makensis /DVERSION=2.1.6.1 /DSRCDIR=<папка сборки> /DOUTFILE=<setup.exe> scripts\installer.nsi
; В SRCDIR лежат wdtt.exe, wdtt-svc.exe, cli\wdtt.exe, install.ps1 и install-svc.ps1.
;
; Регистрацию (задача планировщика «WDTT» с наивысшими правами — запуск без
; UAC, команда `wdtt` в PATH, ярлыки, автозапуск) делает install.ps1 -InPlace:
; та же логика, что при установке скриптом, в одном месте.
;
; Служба WDTTService (install-svc.ps1) ставится отдельно, по желанию. Если она
; уже есть, её файлы заняты, а туннель держит она: тогда обновляет её сам
; install-svc.ps1 — с копией прежних файлов и возвратом при ошибке.

Unicode true
ManifestDPIAware true
SetCompressor /SOLID lzma

!ifndef VERSION
  !define VERSION "0.0.0.0"
!endif
!ifndef SRCDIR
  !define SRCDIR "..\build\bin"
!endif
!ifndef OUTFILE
  !define OUTFILE "wdtt-setup-windows-amd64.exe"
!endif

!define APPNAME "WDTT"
!define PUBLISHER "WDTT (avanturist888 fork)"
!define UNINSTKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\WDTT"

Name "${APPNAME} ${VERSION}"
OutFile "${OUTFILE}"
InstallDir "$PROGRAMFILES64\WDTT"
RequestExecutionLevel admin
ShowInstDetails show
ShowUninstDetails show

VIProductVersion "${VERSION}"
VIAddVersionKey /LANG=0 "ProductName" "${APPNAME}"
VIAddVersionKey /LANG=0 "FileDescription" "WDTT installer"
VIAddVersionKey /LANG=0 "FileVersion" "${VERSION}"
VIAddVersionKey /LANG=0 "ProductVersion" "${VERSION}"
VIAddVersionKey /LANG=0 "CompanyName" "${PUBLISHER}"
VIAddVersionKey /LANG=0 "LegalCopyright" "GPL-3.0"

!include "MUI2.nsh"
!include "x64.nsh"

!define MUI_ICON "..\build\windows\icon.ico"
!define MUI_UNICON "..\build\windows\icon.ico"
!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_FUNCTION LaunchApp
!define MUI_FINISHPAGE_RUN_TEXT "Запустить WDTT"

!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "Russian"

; Установщик 32-битный, и простой powershell.exe тоже был бы 32-битным: у него
; другие Program Files и System32. 64-битный виден ему через Sysnative.
Var PowerShell
!macro FindPowerShell
  StrCpy $PowerShell "$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
  ${IfNot} ${FileExists} "$PowerShell"
    StrCpy $PowerShell "$SYSDIR\WindowsPowerShell\v1.0\powershell.exe"
  ${EndIf}
!macroend

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "WDTT работает только на 64-битной Windows." /SD IDOK
    Abort
  ${EndIf}
  SetRegView 64
  !insertmacro FindPowerShell
FunctionEnd

Function un.onInit
  SetRegView 64
  !insertmacro FindPowerShell
FunctionEnd

; Закрыть запущенный WDTT: занятый exe не перезаписать.
!macro StopApp
  DetailPrint "Останавливаю WDTT, если запущен…"
  nsExec::Exec 'taskkill /F /IM wdtt.exe /T'
  Pop $0
  Sleep 1500
!macroend

; $0 = "0", если служба WDTT установлена.
!macro FindService
  nsExec::Exec 'sc.exe query WDTTService'
  Pop $0
!macroend

Function LaunchApp
  ; Через задачу планировщика — с правами, без запроса UAC.
  nsExec::Exec 'schtasks /run /tn WDTT'
  Pop $0
FunctionEnd

Function UpdateService
  ; Папка внутри Program Files: чужая программа не подменит файлы до установки.
  RMDir /r "$INSTDIR\.setup"
  SetOutPath "$INSTDIR\.setup\cli"
  File "${SRCDIR}\cli\wdtt.exe"
  SetOutPath "$INSTDIR\.setup"
  File "${SRCDIR}\wdtt.exe"
  File "${SRCDIR}\wdtt-svc.exe"
  File "${SRCDIR}\install-svc.ps1"
  SetOutPath "$INSTDIR"
  DetailPrint "Обновляю службу WDTT…"
  nsExec::ExecToLog /TIMEOUT=240000 '"$PowerShell" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$INSTDIR\.setup\install-svc.ps1" -Source "$INSTDIR\.setup" -InstallDir "$INSTDIR"'
  Pop $0
  RMDir /r "$INSTDIR\.setup"
  ${If} $0 != "0"
    MessageBox MB_ICONSTOP "Службу WDTT обновить не удалось (код $0), возвращена прежняя версия." /SD IDOK
    SetErrorLevel 2
    Abort
  ${EndIf}
  File "${SRCDIR}\install.ps1"
FunctionEnd

Function InstallApp
  !insertmacro StopApp

  SetOutPath "$INSTDIR"
  File "${SRCDIR}\wdtt.exe"
  File "${SRCDIR}\wdtt-svc.exe"
  File "${SRCDIR}\install.ps1"
  File "${SRCDIR}\install-svc.ps1"
  SetOutPath "$INSTDIR\cli"
  File "${SRCDIR}\cli\wdtt.exe"
  SetOutPath "$INSTDIR"

  DetailPrint "Регистрирую запуск без UAC, команду wdtt и автозапуск…"
  nsExec::ExecToLog /TIMEOUT=180000 '"$PowerShell" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$INSTDIR\install.ps1" -InPlace -InstallDir "$INSTDIR" -AutoStart'
  Pop $0
  ${If} $0 != "0"
    MessageBox MB_ICONEXCLAMATION "Регистрация завершилась с кодом $0. Подробности — в %TEMP%\wdtt-install.log." /SD IDOK
    SetErrorLevel 2
  ${EndIf}

FunctionEnd

Section "WDTT" SecMain
  SectionIn RO
  !insertmacro FindService
  ${If} $0 == "0"
    Call UpdateService
  ${Else}
    Call InstallApp
  ${EndIf}

  WriteUninstaller "$INSTDIR\uninstall.exe"
  WriteRegStr HKLM "${UNINSTKEY}" "DisplayName" "${APPNAME}"
  WriteRegStr HKLM "${UNINSTKEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${UNINSTKEY}" "Publisher" "${PUBLISHER}"
  WriteRegStr HKLM "${UNINSTKEY}" "DisplayIcon" "$INSTDIR\wdtt.exe"
  WriteRegStr HKLM "${UNINSTKEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNINSTKEY}" "URLInfoAbout" "https://github.com/avanturist888/proxy-turn-vk-windows"
  WriteRegStr HKLM "${UNINSTKEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "${UNINSTKEY}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKLM "${UNINSTKEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINSTKEY}" "NoRepair" 1
SectionEnd

Section "Uninstall"
  !insertmacro FindService
  ${If} $0 == "0"
    DetailPrint "Удаляю службу WDTT…"
    nsExec::ExecToLog /TIMEOUT=120000 '"$PowerShell" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$INSTDIR\install-svc.ps1" -Uninstall -InstallDir "$INSTDIR"'
    Pop $0
    ${If} $0 != "0"
      MessageBox MB_ICONSTOP "Не удалось удалить службу WDTT (код $0). Удаление прервано." /SD IDOK
      SetErrorLevel 2
      Abort
    ${EndIf}
  ${EndIf}
  !insertmacro StopApp
  DetailPrint "Возвращаю DNS и убираю задачи, ярлыки, PATH и автозапуск…"
  nsExec::ExecToLog /TIMEOUT=120000 '"$PowerShell" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$INSTDIR\install.ps1" -Uninstall -KeepFiles -InstallDir "$INSTDIR"'
  Pop $0
  ${If} $0 != "0"
    MessageBox MB_ICONSTOP "Не удалось вернуть настройки DNS или снять задачи (код $0). Удаление прервано, чтобы сохранить инструмент восстановления. Подробности — в %TEMP%\wdtt-install.log." /SD IDOK
    SetErrorLevel 2
    Abort
  ${EndIf}

  Delete "$INSTDIR\cli\wdtt.exe"
  Delete "$INSTDIR\cli\wdtt.exe.old-*"
  Delete "$INSTDIR\cli\wdtt.exe.prev*"
  Delete "$INSTDIR\cli\wdtt.exe.failed*"
  RMDir "$INSTDIR\cli"
  Delete "$INSTDIR\wdtt.exe"
  Delete "$INSTDIR\wdtt.exe.old-*"
  Delete "$INSTDIR\wdtt.exe.prev*"
  Delete "$INSTDIR\wdtt.exe.failed*"
  Delete "$INSTDIR\wdtt-svc.exe"
  Delete "$INSTDIR\wdtt-svc.exe.old-*"
  Delete "$INSTDIR\wdtt-svc.exe.prev*"
  Delete "$INSTDIR\wdtt-svc.exe.failed*"
  Delete "$INSTDIR\install-svc.ps1"
  Delete "$INSTDIR\install-svc.ps1.old-*"
  Delete "$INSTDIR\install-svc.ps1.prev*"
  Delete "$INSTDIR\install-svc.ps1.failed*"
  Delete "$INSTDIR\install.ps1"
  Delete "$INSTDIR\install.ps1.prev*"
  Delete "$INSTDIR\install.ps1.failed*"
  Delete "$INSTDIR\uninstall.exe"
  RMDir /r "$INSTDIR\.update-stage"
  RMDir "$INSTDIR"
  DeleteRegKey HKLM "${UNINSTKEY}"
  ; Настройки и профили (%APPDATA%\wdtt) остаются — переустановка их подхватит.
SectionEnd
