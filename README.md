# AntiRAT v1.0

Специализированный инструмент обнаружения, статического декодирования конфигураций и нейтрализации троянов удалённого доступа (`RAT`) для Windows (`C++20` + `WebView2`).

## Возможности

- **Структурный и криптографический анализ без опоры на простые строки (`src/structural_detector.cpp`):**
  - Извлечение сертификатов взаимной TLS-аутентификации `X.509 DER` прямо из файлов и виртуальной памяти процессов (`AsyncRAT`, `Quasar`, `Pulsar`, `VenomRAT`, `DcRat`, `Liberium`, `PureHVNC`, `Orcus`, `BoratRAT`, `WorldWind`, `WebRAT`).
  - Расшифровка ресурса `RT_RCDATA/SETTINGS` (`RC4`) для `Remcos RAT` с извлечением `C2 host:port`.
  - Анализ потоков `.NET CLR` (`BSJB` / `#US` и `PBKDF2`-солей) даже при затёртых заголовках `MZ/PE` в ОЗУ.
  - Разбор таблиц `Go pclntab` для `WebRAT v1/v2`, `Sliver`, `SparkRAT`, `AdaptixC2`.
- **Инспекция памяти, ядра и скрытых сессий (`src/mem_scanner.cpp`, `src/hvnc_ipc_scanner.cpp`):**
  - Поиск `Reflective PE` в `MEM_PRIVATE`, инжектов `.NET` в системные процессы и патчей `AmsiScanBuffer` / `EtwEventWrite`.
  - Обнаружение скрытых рабочих столов `HVNC` (`WinSta0`), ядерных мьютексов `Mutant` и именованных пайпов RAT.
  - Безопасное снятие флага `BreakOnTermination` перед заморозкой дерева процессов (`NtSuspendProcess`) без риска `BSOD 0xEF` и перемещение файлов в зашифрованный карантин `ARQ2`.
- **Статический анализатор файлов и архивов (`rat_static_inspector.py`):**
  - Разбор исполняемых файлов и запароленных архивов `WinZip AES-256` строго в оперативной памяти без распаковки на диск и без запуска.
  - Извлечение управляющих серверов C2, токенов Telegram-ботов и Discord-вебхуков.

## Сборка из исходного кода

Требования: компилятор `C++20` (`MinGW-w64` / `MSVC`), `CMake 3.20+`, `Python 3.11+`.

```powershell
pip install -r requirements.txt
python build_release.py
```

После сборки в папке `dist/` создаются:
- `dist/AntiRAT/` — готовая портативная директория программы (`antirat_gui.exe`, `antirat.exe`, `antirat_ui.exe`, `Uninstall.exe`).
- `dist/AntiRAT_Setup.exe` — собственный графический установщик под Windows со сжатием `LZMS` и проверкой целостности `SHA-256` (дополнительно в `installer/antirat.iss` приложен скрипт для Inno Setup).

## Режимы командной строки (`antirat.exe`)

```powershell
antirat.exe --scan --deep
antirat.exe --clean --deep
antirat.exe --inspect sample.zip
antirat.exe --update-intel
antirat.exe --selftest
```

## Социальные сети:
- Telegram: https://t.me/antiratnik
