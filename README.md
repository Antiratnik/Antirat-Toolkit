# AntiRAT v1.1

Специализированный инструмент обнаружения, статического декодирования конфигураций и нейтрализации троянов удалённого доступа (`RAT`), юзермод-руткитов и предзагрузочных угроз (`Bootkit` / `BYOVD`) для Windows (`C++20` + `WebView2`).

Telegram: https://t.me/antiratnik

## Ключевые возможности v1.1

- **Структурный и криптографический анализ без опоры на простые строки (`src/structural_detector.cpp`, `rat_static_inspector.py`):**
  - Распаковка и рекурсивный разбор многослойных `.NET`-крипторов (`AES-256-CBC` + `GZip`, биективные алфавиты `Liberium 1.8`, ресурсные загрузчики `Vanish` / `Bat sRAT`, `OpenRAT`, `XWorm`, `AsyncRAT`, `VenomRAT`, `DcRat`) строго в ОЗУ без сброса файлов на диск и без запуска.
  - Извлечение сертификатов взаимной TLS-аутентификации `X.509 DER`, расшифровка `RT_RCDATA/SETTINGS` (`RC4`) для `Remcos RAT` и разбор таблиц `Go pclntab` (`WebRAT v1/v2`, `Sliver`, `SparkRAT`, `AdaptixC2`).
  - Разбор запароленных архивов (`WinZip AES-256`) в памяти с извлечением управляющих серверов C2, токенов авторизации, мьютексов, Telegram-ботов и Discord-вебхуков.
- **Инспекция памяти, ядра и скрытых процессов (`src/mem_scanner.cpp`, `src/hvnc_ipc_scanner.cpp`):**
  - Поиск `Reflective PE` и динамических сборок `.NET` (`BSJB` / `Assembly.Load`) в приватной памяти `MEM_PRIVATE`, включая подписанные системные LOLBin-хосты (`powershell`, `pwsh`, `msbuild`, `regasm`, `installutil`, `mshta` и др.).
  - Детект inline- и IL-патчей `AmsiScanBuffer` / `EtwEventWrite`, скрытых рабочих столов `HVNC` (`WinSta0`), ядерных мьютексов `Mutant` и именованных пайпов RAT.
  - Обнаружение скрытых руткитами процессов (`DKOM` / `r77`) методом двойной сверки снимков `CreateToolhelp32Snapshot` с прямым перебором PID.
- **Защита загрузочной области и ядра (`src/bootkit_scanner.cpp`):**
  - Аудит `SystemCodeIntegrity` (`TESTSIGNING`, `DEBUG`), хранилища `BCD` (`nointegritychecks`, подмена путей `.efi` с учётом Linux dual-boot / `UEFI CA`), защитного `GPT MBR` (`LBA 0`) и раздела `ESP` (`WinVerifyTrust` + сверка `bootmgfw.efi` с эталоном `Windows\Boot\EFI` и `WinSxS` + `YARA`).
  - Контроль измерений `TPM TCG Event Log` (`tbs.dll`) против локального эталона с `HMAC-SHA256` и выявление уязвимых `BYOVD`-драйверов обхода DSE (`iqvw64e.sys`, `rtcore64.sys`, `dbutil_2_3.sys`, `gdrv.sys` и др.).
  - Автоматическое лечение с перезагрузкой (`--boot-remediate --reboot`): отключение вредоносных драйверов (`Start=4`), постановка в очередь раннего удаления, сброс `BCD`, восстановление `bootmgfw.efi`, а для стелс-сценариев — подготовка верифицированной одноразовой копии `WinRE` (`wimgapi` / `DISM` с проверкой `BitLocker`, подписей Microsoft и `YARA`) без ручного ввода команд.
- **Точки закрепления, сеть и реакция (`src/persistence_scanner.cpp`, `src/net_scanner.cpp`, `src/remediator.cpp`, `antirat_gui.py`):**
  - Проверка `System32`/`SysWOW64` на подмену без владельца `TrustedInstaller`, расширенный аудит `Winlogon` (`HKLM` и `HKCU`: `Shell`, `Userinit`, `Taskman`, `AppSetup`, `GinaDLL`, `System`, `Notify`), `AppInit_DLLs`, `NetSh`, `Print\Monitors`, `LSA`, подписок `WMI`, задач Планировщика, `.LNK`/скриптов и альтернативных потоков `NTFS ADS`.
  - Анализ активных сокетов и системного кэша DNS (`DnsGetCacheDataTable`) с защитой от ложных срабатываний на VPN.
  - Безопасная заморозка дерева процессов (`NtSuspendProcess` + снятие `BreakOnTermination` без `BSOD 0xEF`), зашифрованный карантин `ARQ2`, авто-рескан против `watchdog`-скриптов, блокировка C2 в Windows Firewall в 1 клик, фоновый режим `Watchdog` в трее, проверка обновлений баз по `Ed25519`-манифесту и обезличенный экспорт отчётов.

## Сборка из исходного кода

Требования: компилятор `C++20` (`MinGW-w64` / `MSVC`), `CMake 3.20+`, `Python 3.11+`.

```powershell
pip install -r requirements.txt
python build_release.py
```

После сборки в папке `dist/` создаются:
- `dist/AntiRAT/` — портативная директория программы (`antirat_gui.exe`, `antirat.exe`, `antirat_ui.exe`, `Uninstall.exe`).
- `dist/AntiRAT_Setup.exe` — графический установщик под Windows со сжатием `LZMS` и проверкой целостности `SHA-256` (в `installer/antirat.iss` также приложен скрипт для Inno Setup).

## Режимы командной строки (`antirat.exe`)

```powershell
antirat.exe --scan --deep
antirat.exe --clean --deep
antirat.exe --clean --yes --boot-remediate --reboot
antirat.exe --inspect sample.zip
antirat.exe --update-intel
antirat.exe --selftest
```

## Сообщество и обновления

Telegram: https://t.me/antiratnik
