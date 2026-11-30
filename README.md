# AntiRAT v1.2

Специализированный инструмент обнаружения, статического декодирования конфигураций и нейтрализации троянов удалённого доступа (`RAT`), винлокеров (`Winlocker`), юзермод-руткитов и предзагрузочных угроз (`Bootkit` / `BYOVD` / `Hypervisor Hijack`) для Windows (`C++20` + `WebView2`).

Telegram: https://t.me/antiratnik

## Ключевые возможности v1.2

- **Структурный, криптографический и статический анализ в ОЗУ (`src/structural_detector.cpp`, `rat_static_inspector.py`):**
  - Распаковка и рекурсивный разбор многослойных `.NET`-крипторов (`AES-256-CBC` + `GZip`, `TripleDES-CBC` + `GZip` для `PureRAT v4.0 / PCLoader`, биективные алфавиты `Liberium 1.8`, ресурсные загрузчики `Vanish` / `Bat sRAT`, `OpenRAT`, `XWorm`, `AsyncRAT`, `VenomRAT`, `DcRat`, Protobuf-конфиги `GClass3`) строго в ОЗУ без сброса файлов на диск и без запуска, а также статический экстрактор PIN/паролей и хешей разблокировки исключительно для винлокеров (`Winlocker`).
  - Интеграция **Detect It Easy (`diec.exe`)** и отключаемого **ILSpy (`ilspycmd`)** (декомпиляция C# `.NET`-сборок в ОЗУ, поиск C2-URL, токенов и инъекций), а также загрузка YARA-правил (`yara.compile(source=...)`) без проблем с кириллическими путями в профилях Windows.
  - Извлечение сертификатов взаимной TLS-аутентификации `X.509 DER`, расшифровка `RT_RCDATA/SETTINGS` (`RC4`) для `Remcos RAT` и разбор таблиц `Go pclntab` (`WebRAT v1/v2`, `Sliver`, `SparkRAT`, `AdaptixC2`).
  - Разбор запароленных архивов (`WinZip AES-256`) в памяти с извлечением управляющих серверов C2, токенов авторизации, мьютексов, Telegram-ботов и Discord-вебхуков.

- **Инспекция памяти, ядра, папок и скрытых процессов (`src/mem_scanner.cpp`, `src/hvnc_ipc_scanner.cpp`):**
  - Поиск `Reflective PE` и динамических сборок `.NET` (`BSJB` / `Assembly.Load`) в приватной памяти `MEM_PRIVATE`, включая подписанные системные LOLBin-хосты (`powershell`, `pwsh`, `msbuild`, `regasm`, `installutil`, `mshta` и др.).
  - Детект inline- и IL-патчей `AmsiScanBuffer` / `EtwEventWrite`, скрытых рабочих столов `HVNC` (`WinSta0`), ядерных мьютексов `Mutant` и именованных пайпов RAT.
  - Обнаружение скрытых руткитами процессов (`DKOM` / `r77`) методом двойного снимка `CreateToolhelp32Snapshot` (до и после `WTSEnumerateProcessesW`) с проверкой цифровой подписи (`Authenticode` / `WinVerifyTrust`), а также активных блокировщиков экрана (`Winlocker`).
  - Целевое сканирование папок и съёмных накопителей (`--scan-path` и вкладка «Папка / Флешка» с глубоким статическим проходом и ILSpy-анализом .NET).

- **Защита загрузочной области, Secure Boot и ядра (`src/bootkit_scanner.cpp`, `rules/Windows_Bootkit_BlackLotus_BlackX.yar`):**
  - Аудит `SystemCodeIntegrity` (`TESTSIGNING`, `DEBUG`), хранилища `BCD` (`nointegritychecks`, подмена путей `.efi` с учётом Linux dual-boot / `UEFI CA`), защитного `GPT MBR` (`LBA 0`) и полный рекурсивный обход дерева `\EFI\` на разделе `ESP` (`WinVerifyTrust`, `YARA`, `ALRM`/`cloak.dat`).
  - Проверка переменной **UEFI `dbx`** на наличие отзыва `Windows Production PCA 2011` (`CVE-2022-21894` / Baton Drop для `BlackLotus` / `BlackX`), детект даунгрейда подписанного Microsoft `bootmgfw.efi` по версии PE и специализированные YARA-правила `BlackLotus/BlackX`.
  - Контроль аппаратного журнала `TPM TCG Event Log` (`PCR[4]` против повторных загрузок `bootmgfw.efi` и безфайловых EFI-модулей из ОЗУ), выявление уязвимых шимов (`UEFI Driver Publisher`) и переименованных `BYOVD`-драйверов.
  - Автоматическое лечение с перезагрузкой (`--boot-remediate --reboot`): отключение вредоносных драйверов (`Start=4`), очередь раннего удаления, сброс `BCD`, применение отзыва `SecureBoot AvailableUpdates=0x5944` + запуск `\Microsoft\Windows\PI\Secure-Boot-Update`, восстановление `bootmgfw.efi`, а для сложных буткитов — одноразовый обход через `UEFI NVRAM BootNext` в изолированную папку `\EFI\AntiRAT_Rescue\` и верифицированную копию `WinRE`.

- **Точки закрепления, реакция и защита папки установки (`src/persistence_scanner.cpp`, `src/remediator.cpp`, `src/installer_stub.cpp`, `src/gui_launcher.cpp`):**
  - Расширенный аудит `Winlogon`, `IFEO`, утилит специальных возможностей, `AeDebug`, `SilentProcessExit`, `SCRNSAVE.EXE`, `Active Setup`, модулей `Discord`, ярлыков браузеров (`.lnk`), `AppInit_DLLs`, `NetSh`, `Print\Monitors`, `LSA`, подписок `WMI`, Планировщика задач, `System32`/`SysWOW64` и `NTFS ADS`.
  - Анализ активных сокетов и системного кэша DNS (`DnsGetCacheDataTable`) с исключением легитимных VPN.
  - Безопасная заморозка дерева процессов (`NtSuspendProcess` + снятие `BreakOnTermination` без `BSOD 0xEF`), зашифрованный карантин **`ARQ3`**, пошаговый прогресс-бар нейтрализации (`[CLEAN_PROGRESS]`), восстановление политик Windows (`--repair-system`), автообновление в 1 клик с верификацией `SHA-256` по `Ed25519`-манифесту, блокировка C2 в Firewall и фоновый `Watchdog` в трее.
  - Защита установленной папки: `SYSTEM`-strict `PROTECTED_DACL` на корневую директорию, `_internal\` и бинарники (`Uninstall.exe` и обновление автоматически снимают блокировку через `SeTakeOwnershipPrivilege`/`SeRestorePrivilege`), проверка отсутствия junction/symlink (`reparse point`) и верификация SHA-256 всех модулей `_internal\` перед запуском GUI.

## Сборка из исходного кода

Требования: компилятор `C++20` (`MinGW-w64` / `MSVC`), `CMake 3.20+`, `Python 3.11+`.

```powershell
pip install -r requirements.txt
python build_release.py
```

После сборки в папке `dist/` создаются:
- `dist/AntiRAT/` — портативная директория программы (`antirat_gui.exe`, `antirat.exe`, `antirat_ui.exe`, `Uninstall.exe`).
- `dist/AntiRAT_Setup.exe` — графический установщик под Windows со сжатием `LZMS`, проверкой целостности `SHA-256` и автоматической защитой ACL каталога установки (в `installer/antirat.iss` также приложен скрипт для Inno Setup).

## Режимы командной строки (`antirat.exe`)

```powershell
antirat.exe --scan --deep
antirat.exe --scan-path "E:\Suspicious"
antirat.exe --scan-path "E:\Suspicious" --clean --yes
antirat.exe --clean --deep
antirat.exe --clean --yes --boot-remediate --reboot
antirat.exe --quarantine-file "C:\path\to\sample.exe"
antirat.exe --repair-system
antirat.exe --inspect sample.zip
antirat.exe --update-intel
antirat.exe --selftest
```

## Сообщество и обновления

Telegram: https://t.me/antiratnik
