#include "common.hpp"
#include "bootkit_scanner.hpp"
#include "hvnc_ipc_scanner.hpp"
#include "mem_scanner.hpp"
#include "net_scanner.hpp"
#include "pe_trust.hpp"
#include "persistence_scanner.hpp"
#include "remediator.hpp"
#include "selftest.hpp"
#include "structural_detector.hpp"
#include "yara_lite.hpp"
#if __has_include("self_defense.hpp")
#include "self_defense.hpp"
#endif
#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <thread>
#include <unordered_map>
#include <unordered_set>

namespace {

struct UserExclusions {
    std::vector<std::wstring> paths;
    std::unordered_set<std::string> hashes;
};

UserExclusions LoadUserExclusions(const std::filesystem::path& file) {
    UserExclusions res;
    if (file.empty() || !std::filesystem::exists(file)) return res;
    std::ifstream ef(file);
    std::string ln;
    while (std::getline(ef, ln)) {
        while (!ln.empty() && (ln.back() == '\r' || ln.back() == '\n' || ln.back() == ' ')) ln.pop_back();
        size_t s = 0;
        while (s < ln.size() && (ln[s] == ' ' || ln[s] == '\t')) ++s;
        if (s > 0) ln.erase(0, s);
        if (ln.empty()) continue;

        std::string low = antirat::ToLowerA(ln);
        if (low.rfind("sha256:", 0) == 0) {
            std::string hex;
            for (size_t i = 7; i < low.size(); ++i) {
                char c = low[i];
                if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) hex.push_back(c);
                else break;
            }
            if (hex.size() == 64) res.hashes.insert(std::move(hex));
            continue;
        }
        res.paths.push_back(antirat::ToLowerW(antirat::ExpandEnvW(antirat::Utf8ToWide(ln))));
    }
    return res;
}

void SetupConsoleUtf8() {
    std::cout << std::unitbuf;
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hOut != INVALID_HANDLE_VALUE) {
        DWORD mode = 0;
        if (GetConsoleMode(hOut, &mode)) {
            SetConsoleMode(hOut, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
        }
    }
}

const char* ColorForSeverity(antirat::Severity s) {
    switch (s) {
        case antirat::Severity::CRITICAL: return "\033[91m";
        case antirat::Severity::HIGH:     return "\033[31m";
        case antirat::Severity::MEDIUM:   return "\033[33m";
        case antirat::Severity::LOW:      return "\033[36m";
    }
    return "";
}

antirat::Severity ParseSeverityArg(const std::string& s) {
    std::string u = antirat::ToLowerA(s);
    if (u == "low") return antirat::Severity::LOW;
    if (u == "high") return antirat::Severity::HIGH;
    if (u == "critical") return antirat::Severity::CRITICAL;
    return antirat::Severity::MEDIUM;
}

void PrintHelp() {
    std::cout
        << "AntiRAT v1.2 — Специализированный сканер и нейтрализатор RAT\n\n"
        << "Использование:\n"
        << "  antirat.exe [режим] [опции]\n\n"
        << "Режимы:\n"
        << "  --scan                     Многопоточная проверка ОЗУ, сертификатов TLS, метаданных CLR/Go, HVNC, C2 и автозапуска\n"
        << "  --scan-path <путь>         Быстрая целевая проверка указанной папки или сменного диска\n"
        << "  --clean                    Нейтрализация угроз (снятие BSOD-защиты + заморозка процессов + карантин)\n"
        << "  --low-priority             Пониженный приоритет ЦП/I-O для тихого фонового сканирования\n"
        << "  --inspect <файл/zip>       Статический разбор файла или парольного .zip строго в ОЗУ (без запуска)\n"
        << "  --yara-audit               Проверить компиляцию и даты всех YARA-правил RAT (JSON)\n"
        << "  --update-intel             Обновить облачные наборы YARA-правил RAT и базу C2 IP\n"
        << "  --selftest                 Интеграционная самопроверка подсистем обнаружения и карантина\n"
        << "  --quarantine-list          Показать содержимое зашифрованного карантина\n"
        << "  --restore <ID>             Восстановить объект из карантина\n\n"
        << "Опции:\n"
        << "  --dump-mem                 Сохранять дампы обнаруженных в ОЗУ модулей RAT в папку dumps/\n"
        << "  --deep                     Глубокая проверка файлов в %TEMP%, %APPDATA% и %PUBLIC%\n"
        << "  --no-mem                   Пропустить проверку виртуальной памяти процессов\n"
        << "  --exclusions-file <path>   Файл пользовательских исключений (UTF-8)\n"
        << "  --targets-file <path>      Обезвредить только указанные цели (UTF-8)\n"
        << "  --min-severity <S>         Порог: LOW | MEDIUM | HIGH | CRITICAL (по умолчанию: MEDIUM)\n"
        << "  --yes, -y                  Выполнить очистку без запроса подтверждения\n"
        << "  --report <path.json>       Сохранить отчёт в JSON\n";
}

std::wstring QuoteWin32Arg(const std::wstring& arg) {
    std::wstring out = L"\"";
    size_t backslashes = 0;
    for (wchar_t ch : arg) {
        if (ch == L'\\') {
            ++backslashes;
        } else if (ch == L'"') {
            out.append(backslashes * 2 + 1, L'\\');
            out.push_back(L'"');
            backslashes = 0;
        } else {
            out.append(backslashes, L'\\');
            out.push_back(ch);
            backslashes = 0;
        }
    }
    out.append(backslashes * 2, L'\\');
    out.push_back(L'"');
    return out;
}

int RunStaticFileInspect(const std::filesystem::path& target,
                         const std::filesystem::path& rulesDir,
                         const std::filesystem::path& projectRoot) {
    if (!std::filesystem::exists(target)) {
        std::cout << "[-] Файл не найден: " << antirat::WideToUtf8(target.wstring()) << "\n";
        return 1;
    }

    std::cout << "[*] Нативный C++ статический анализ файла (без запуска): "
              << antirat::WideToUtf8(target.wstring()) << "\n";
    std::wstring extLow = antirat::ToLowerW(target.extension().wstring());
    bool isArchive = (extLow == L".zip" || extLow == L".rar" || extLow == L".7z");
    if (!isArchive) {
        antirat::PEAnalysis pe = antirat::AnalyzePEFile(target);
        std::cout << "    - Подпись Authenticode: " << antirat::TrustToString(pe.trust) << "\n"
                  << "    - Формат PE:            " << (pe.is_valid_pe ? (pe.is_64bit ? "PE32+ (x64)" : "PE32 (x86)") : "Не PE")
                  << (pe.is_dotnet ? " [.NET CLR]" : "") << "\n"
                  << "    - Размер ядра / оверлея: " << pe.core_pe_size << " байт / " << pe.overlay_size << " байт"
                  << (pe.has_bloated_overlay ? " \033[91m[BINARY BLOATING]\033[0m" : "") << "\n"
                  << "    - Макс. энтропия секций: " << pe.max_section_entropy << " (" << pe.high_entropy_section << ")\n";

        if (auto stHit = antirat::StructuralRatDetector::AnalyzeFile(target); stHit.matched) {
            std::cout << "    - \033[91m[STRUCTURAL HIT]\033[0m  " << stHit.family << " — " << stHit.detail << "\n";
        } else {
            std::cout << "    - Структурный детектор: совпадений нет\n";
        }

        antirat::YaraEngine yara;
        yara.LoadRulesFromDirectory(rulesDir);
        auto hits = yara.ScanFile(target, 48);
        if (hits.empty()) {
            std::cout << "    - Нативный RAT YARA:    совпадений нет\n";
        } else {
            for (const auto& h : hits) {
                std::cout << "    - \033[91m[RAT YARA HIT]\033[0m    " << h.rule_name << " (" << h.threat_name << ")\n";
            }
        }
    } else {
        std::cout << "    - Обнаружен архив (" << antirat::WideToUtf8(extLow) << "): распаковка и разбор конфигурации строго в ОЗУ...\n";
    }

    std::filesystem::path pyScript = projectRoot / "rat_static_inspector.py";
    if (!std::filesystem::exists(pyScript) && std::filesystem::exists(projectRoot.parent_path() / "rat_static_inspector.py")) {
        pyScript = projectRoot.parent_path() / "rat_static_inspector.py";
    }
    if (std::filesystem::exists(pyScript)) {
        wchar_t pyBuf[MAX_PATH * 2]{};
        DWORD n = SearchPathW(nullptr, L"python.exe", nullptr, MAX_PATH * 2, pyBuf, nullptr);
        if (n > 0 && n < MAX_PATH * 2) {
            std::cout << "\n[*] Расширенный статический декодер конфигураций RAT:\n";
            std::wstring pyExe(pyBuf, n);
            std::wstring cmdLine = QuoteWin32Arg(pyExe) + L" " +
                                   QuoteWin32Arg(pyScript.wstring()) + L" " +
                                   QuoteWin32Arg(target.wstring()) + L" --rules-dir " +
                                   QuoteWin32Arg(rulesDir.wstring());
            STARTUPINFOW si{};
            si.cb = sizeof(si);
            PROCESS_INFORMATION pi{};
            if (CreateProcessW(pyExe.c_str(), cmdLine.data(), nullptr, nullptr, FALSE,
                               0, nullptr, nullptr, &si, &pi)) {
                WaitForSingleObject(pi.hProcess, 60000);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
        }
    }
    return 0;
}

}

int main(int argc, char* argv[]) {
    antirat::UnhookLocalNtdll();
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);

    for (int i = 1; i < argc; ++i) {
        if (std::string(argv[i]) == "--mock-implant") {
            return antirat::RunMockImplantPayload();
        }
    }
#if __has_include("self_defense.hpp")
    antirat::EnableSelfDefense(true);
#endif

    SetupConsoleUtf8();

    wchar_t exeBuf[MAX_PATH * 2]{};
    GetModuleFileNameW(nullptr, exeBuf, MAX_PATH * 2);
    std::filesystem::path selfExe(exeBuf);
    std::filesystem::path baseDir = selfExe.parent_path();
    std::filesystem::path rulesDir = baseDir / "rules";
    if (!std::filesystem::exists(rulesDir) && std::filesystem::exists(baseDir.parent_path() / "rules")) {
        rulesDir = baseDir.parent_path() / "rules";
    }
    std::filesystem::path quarantineDir = baseDir / "quarantine";
    std::filesystem::path dumpsDir;

    bool modeClean = false;
    bool modeUpdate = false;
    bool modeSelfTest = false;
    bool modeQList = false;
    bool modeYaraAudit = false;
    bool dumpMem = false;
    std::string restoreId;
    std::filesystem::path inspectTarget;
    std::filesystem::path quarantineTarget;
    std::string quarantineFamily = "StaticInspector.Sample";
    uint32_t rescueLockerPid = 0;
    bool deepScan = false;
    bool scanMem = true;
    bool lowPriority = false;
    bool autoYes = false;
    bool modeBootRemediate = false;
    bool modeRepairSystem = false;
    bool triggerReboot = false;
    bool forceWinRe = false;
    antirat::Severity minSeverity = antirat::Severity::MEDIUM;
    std::filesystem::path scanCustomPath;
    std::filesystem::path reportPath;
    std::filesystem::path targetsFile;
    std::filesystem::path exclusionsFile;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--help" || arg == "-h") {
            PrintHelp();
            return 0;
        } else if (arg == "--scan") {
            modeClean = false;
        } else if (arg == "--scan-path" && i + 1 < argc) {
            scanCustomPath = antirat::Utf8ToWide(argv[++i]);
        } else if (arg == "--clean") {
            modeClean = true;
        } else if (arg == "--low-priority") {
            lowPriority = true;
        } else if (arg == "--inspect" && i + 1 < argc) {
            inspectTarget = antirat::Utf8ToWide(argv[++i]);
        } else if (arg == "--update-intel") {
            modeUpdate = true;
        } else if (arg == "--selftest") {
            modeSelfTest = true;
        } else if (arg == "--quarantine-list") {
            modeQList = true;
        } else if (arg == "--yara-audit") {
            modeYaraAudit = true;
        } else if (arg == "--restore" && i + 1 < argc) {
            restoreId = argv[++i];
        } else if (arg == "--quarantine-file" && i + 1 < argc) {
            quarantineTarget = antirat::Utf8ToWide(argv[++i]);
        } else if (arg == "--rescue-locker-pid" && i + 1 < argc) {
            try { rescueLockerPid = static_cast<uint32_t>(std::stoul(argv[++i])); } catch (...) {}
        } else if (arg == "--family" && i + 1 < argc) {
            quarantineFamily = argv[++i];
        } else if (arg == "--dump-mem") {
            dumpMem = true;
        } else if (arg == "--deep") {
            deepScan = true;
        } else if (arg == "--no-mem") {
            scanMem = false;
        } else if (arg == "--yes" || arg == "-y") {
            autoYes = true;
        } else if (arg == "--boot-remediate") {
            modeBootRemediate = true;
        } else if (arg == "--repair-system") {
            modeRepairSystem = true;
        } else if (arg == "--reboot") {
            triggerReboot = true;
        } else if (arg == "--winre") {
            forceWinRe = true;
        } else if (arg == "--min-severity" && i + 1 < argc) {
            minSeverity = ParseSeverityArg(argv[++i]);
        } else if (arg == "--report" && i + 1 < argc) {
            reportPath = antirat::Utf8ToWide(argv[++i]);
        } else if (arg == "--targets-file" && i + 1 < argc) {
            targetsFile = antirat::Utf8ToWide(argv[++i]);
        } else if (arg == "--exclusions-file" && i + 1 < argc) {
            exclusionsFile = antirat::Utf8ToWide(argv[++i]);
        } else if (arg == "--rules-dir" && i + 1 < argc) {
            rulesDir = antirat::Utf8ToWide(argv[++i]);
        } else if (arg == "--quarantine-dir" && i + 1 < argc) {
            quarantineDir = antirat::Utf8ToWide(argv[++i]);
        }
    }

    if (dumpMem) {
        dumpsDir = baseDir / "dumps";
    }

    if (!inspectTarget.empty()) {
        return RunStaticFileInspect(inspectTarget, rulesDir, baseDir);
    }

    if (modeYaraAudit) {
        antirat::YaraEngine yara;
        yara.LoadRulesFromDirectory(rulesDir);
        std::cout << "{\n  \"total_compiled_rules\": " << yara.RuleCount() << ",\n  \"rules\": [\n";
        const auto& rlist = yara.Rules();
        for (size_t i = 0; i < rlist.size(); ++i) {
            const auto& r = rlist[i];
            std::string status = (r.date_str >= "2024-01-01" || r.date_str == "2026") ? "ACTUAL" : "VERIFIED_INVARIANT";
            std::cout << "    {\"name\": \"" << antirat::JsonEscape(r.name)
                      << "\", \"family\": \"" << antirat::JsonEscape(r.threat_name)
                      << "\", \"file\": \"" << antirat::JsonEscape(r.source_file.empty() ? "<builtin>" : r.source_file)
                      << "\", \"date\": \"" << antirat::JsonEscape(r.date_str)
                      << "\", \"patterns\": " << r.patterns.size()
                      << ", \"status\": \"" << status << "\"}"
                      << (i + 1 < rlist.size() ? "," : "") << "\n";
        }
        std::cout << "  ]\n}\n";
        return 0;
    }

    antirat::EnableDebugPrivilege();
    antirat::Remediator remediator(quarantineDir);

    if (modeQList) {
        remediator.PrintQuarantineList();
        return 0;
    }

    if (!restoreId.empty()) {
        std::string msg;
        bool ok = remediator.RestoreById(restoreId, msg);
        std::cout << (ok ? "[+] " : "[-] ") << msg << "\n";
        return ok ? 0 : 1;
    }

    if (!quarantineTarget.empty()) {
        std::string msg;
        bool ok = remediator.QuarantineFile(quarantineTarget.wstring(), quarantineFamily, msg);
        std::cout << "{\"ok\": " << (ok ? "true" : "false")
                  << ", \"message\": \"" << antirat::JsonEscape(msg) << "\"}\n";
        return ok ? 0 : 1;
    }

    if (rescueLockerPid > 4) {
        HANDLE hQ = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, rescueLockerPid);
        if (!hQ) {
            std::cout << "{\"ok\": false, \"safe\": true, \"reason\": \"process_gone\"}\n";
            return 0;
        }
        wchar_t pbuf[MAX_PATH * 2]{};
        DWORD psz = MAX_PATH * 2;
        std::wstring fullPath;
        if (QueryFullProcessImageNameW(hQ, 0, pbuf, &psz)) fullPath.assign(pbuf, psz);
        CloseHandle(hQ);

        if (fullPath.empty() || antirat::IsOwnExecutableFile(fullPath)) {
            std::cout << "{\"ok\": false, \"safe\": true, \"reason\": \"own_or_empty\"}\n";
            return 0;
        }
        UserExclusions rescueExcl = LoadUserExclusions(exclusionsFile);
        if (!rescueExcl.paths.empty() || !rescueExcl.hashes.empty()) {
            std::wstring pLow = antirat::ToLowerW(fullPath);
            for (const auto& ex : rescueExcl.paths) {
                if (pLow == ex || pLow.rfind(ex + L"\\", 0) == 0) {
                    std::cout << "{\"ok\": false, \"safe\": true, \"reason\": \"excluded\"}\n";
                    return 0;
                }
            }
            if (!rescueExcl.hashes.empty()) {
                std::string fh = antirat::ToLowerA(antirat::Sha256File(fullPath));
                if (!fh.empty() && rescueExcl.hashes.count(fh) > 0) {
                    std::cout << "{\"ok\": false, \"safe\": true, \"reason\": \"excluded\"}\n";
                    return 0;
                }
            }
        }

        antirat::PEAnalysis pe = antirat::AnalyzePEFile(fullPath);
        if (pe.trust == antirat::TrustStatus::TRUSTED_MICROSOFT ||
            pe.trust == antirat::TrustStatus::TRUSTED_THIRD_PARTY ||
            antirat::IsVerifiedSystemBinary(fullPath)) {
            std::cout << "{\"ok\": false, \"safe\": true, \"reason\": \"signed\"}\n";
            return 0;
        }

        auto checkDwordOne = [](HKEY root, const wchar_t* sub, const wchar_t* val) -> bool {
            HKEY hk = nullptr;
            if (RegOpenKeyExW(root, sub, 0, KEY_READ | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS) return false;
            DWORD v = 0, sz = sizeof(v), tp = 0;
            bool hit = (RegQueryValueExW(hk, val, nullptr, &tp, reinterpret_cast<LPBYTE>(&v), &sz) == ERROR_SUCCESS && tp == REG_DWORD && v == 1);
            RegCloseKey(hk);
            return hit;
        };
        const std::wstring polSys = XOR_W(L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System");
        const std::wstring vTask = XOR_W(L"DisableTaskMgr");
        const std::wstring vReg = XOR_W(L"DisableRegistryTools");
        bool policyTamper = checkDwordOne(HKEY_CURRENT_USER, polSys.c_str(), vTask.c_str()) ||
                            checkDwordOne(HKEY_LOCAL_MACHINE, polSys.c_str(), vTask.c_str()) ||
                            checkDwordOne(HKEY_CURRENT_USER, polSys.c_str(), vReg.c_str());
        const std::wstring trayCls = XOR_W(L"Shell_TrayWnd");
        HWND hTray = FindWindowW(trayCls.c_str(), nullptr);
        if (hTray && !IsWindowVisible(hTray)) policyTamper = true;

        bool binTraits = pe.has_winlocker_imports || pe.has_critical_proc_import;
        if (!binTraits && std::filesystem::exists(fullPath)) {
            auto st = antirat::StructuralRatDetector::AnalyzeFile(fullPath);
            if (st.matched && st.family == "Windows.Trojan.Winlocker") binTraits = true;
        }

        bool isConfirmedLocker = binTraits || (policyTamper && antirat::IsUserWritableSuspiciousPath(fullPath));
        if (!isConfirmedLocker) {
            std::cout << "{\"ok\": false, \"safe\": true, \"reason\": \"no_locker_proof\"}\n";
            return 0;
        }

        if (HMODULE hUser = GetModuleHandleW(L"user32.dll")) {
            using FnBlockInput = BOOL(WINAPI*)(BOOL);
            auto pBlock = reinterpret_cast<FnBlockInput>(reinterpret_cast<void*>(GetProcAddress(hUser, XOR_A("BlockInput").c_str())));
            if (pBlock) pBlock(FALSE);
        }
        ClipCursor(nullptr);

        antirat::Finding f;
        f.category = antirat::Category::WINLOCKER_THREAT;
        f.severity = antirat::Severity::CRITICAL;
        f.family = "Winlocker.RealtimeWatchdog";
        f.target = antirat::WideToUtf8(fullPath) + " (PID " + std::to_string(rescueLockerPid) + ")";
        f.reason = "Автоматическая защита: активный неподписанный блокировщик экрана";
        f.pid = rescueLockerPid;
        f.file_path = fullPath;

        auto res = remediator.ExecuteBatch({f});
        bool anyOk = false;
        for (const auto& r : res) if (r.success) anyOk = true;
        std::cout << "{\"ok\": " << (anyOk ? "true" : "false")
                  << ", \"safe\": false, \"neutralized\": " << (anyOk ? "true" : "false")
                  << ", \"target\": \"" << antirat::JsonEscape(f.target) << "\"}\n";
        return anyOk ? 0 : 1;
    }

    if (modeRepairSystem) {
        std::vector<std::string> rLogs;
        int fixed = antirat::Remediator::RepairBrokenWindowsPolicies(rLogs);
        std::cout << "{\"ok\": true, \"fixed_count\": " << fixed << ", \"actions\": [";
        for (size_t i = 0; i < rLogs.size(); ++i) {
            std::cout << "\"" << antirat::JsonEscape(rLogs[i]) << "\"" << (i + 1 < rLogs.size() ? ", " : "");
        }
        std::cout << "]}\n";
        return 0;
    }

    if (modeUpdate) {
        std::filesystem::create_directories(rulesDir);
        std::cout << "[*] Загрузка актуальных YARA-наборов RAT в "
                  << antirat::WideToUtf8(rulesDir.wstring()) << "...\n";
        size_t yCount = antirat::YaraEngine::UpdateRulesFromCloud(rulesDir);
        std::cout << "[+] Обновлено наборов YARA: " << yCount << "\n";

        std::cout << "[*] Загрузка списков C2 IP (Feodo Tracker + IPsum L4)...\n";
        bool ipOk = antirat::NetworkScanner::UpdateC2FeedsFromCloud(rulesDir / "c2_ips.txt");
        std::cout << (ipOk ? "[+] База C2 IP обновлена.\n" : "[-] Не удалось обновить базу C2 IP.\n");
        return (yCount > 0 || ipOk) ? 0 : 1;
    }

    if (modeSelfTest) {
        return antirat::RunLiveSelfTest(selfExe, rulesDir, quarantineDir);
    }

    if (lowPriority) {
        SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS);
        SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN);
    }

    bool elevated = antirat::IsProcessElevated();
    if (!elevated) {
        std::cout << "\033[33m[!] Внимание: запуск без прав Администратора (доступ к WMI ROOT\\subscription и системным службам ограничен).\033[0m\n";
    }

    auto t0 = std::chrono::steady_clock::now();

    antirat::YaraEngine yara;
    size_t extRules = yara.LoadRulesFromDirectory(rulesDir);

    antirat::NetworkScanner netScanner;
    size_t c2Count = 0;
    if (scanCustomPath.empty()) {
        c2Count = netScanner.LoadC2IpFeed(rulesDir / "c2_ips.txt");
        netScanner.LoadC2DomainFeed(rulesDir / "c2_domains.txt");
    }

    unsigned int threads = std::clamp(std::thread::hardware_concurrency(), 2u, 8u);
    std::cout << "[*] Инициализирован движок AntiRAT v1.2:\n"
              << "    - Потоков сканирования ОЗУ:        " << threads << "\n"
              << "    - Скомпилировано YARA-правил RAT:  " << yara.RuleCount() << " (внешних: " << extRules << ")\n"
              << "    - Несигнатурные детекторы:         X.509 TLS CN + Remcos RC4 + .NET BSJB + Go pclntab + AMSI/ETW\n"
              << "    - Индикаторов C2 IP:               " << c2Count << "\n";

    std::vector<antirat::Finding> all;
    size_t checkedCount = 0;
    if (!scanCustomPath.empty()) {
        std::cout << "[PROGRESS] 1/2 Целевая проверка папки/накопителя...\n";
        antirat::PersistenceScanner persistScanner(yara);
        checkedCount = persistScanner.ScanCustomDirectory(scanCustomPath, all);
        std::cout << "[PROGRESS] 2/2 Проверено объектов: " << checkedCount << ", найдено угроз: " << all.size() << "\n";
    } else {
        std::cout << "[PROGRESS] 1/5 Сканирование сети и активных сокетов...\n";
        std::unordered_set<uint32_t> externalTcpPids;
        auto nF = netScanner.ScanActiveConnections(&externalTcpPids);

        std::cout << "[PROGRESS] 2/5 Проверка мьютексов, HVNC и скрытых процессов...\n";
        antirat::HvncAndIpcScanner ipcScanner;
        auto iF = ipcScanner.RunAll();

        std::cout << "[PROGRESS] 3/5 Глубокий анализ ОЗУ и загруженных модулей...\n";
        antirat::MemoryAndProcessScanner memScanner(yara);
        auto mF = memScanner.ScanAllProcesses(scanMem, externalTcpPids, dumpsDir);

        std::cout << "[PROGRESS] 4/5 Аудит автозагрузки (все профили Windows), скриптов и файловых путей...\n";
        antirat::PersistenceScanner persistScanner(yara);
        auto pF = persistScanner.RunAll(deepScan);

        bool hasSuspLocal = (!mF.empty() || !iF.empty());
        auto dnsF = netScanner.ScanDnsCache(hasSuspLocal);
        nF.insert(nF.end(), std::make_move_iterator(dnsF.begin()), std::make_move_iterator(dnsF.end()));

        std::cout << "[PROGRESS] 5/5 Проверка целостности загрузки (ESP, BCD, TPM, BYOVD)...\n";
        antirat::BootkitScanner bootScanner(yara);
        antirat::BootBaselineStatus bootSt{};
        auto bF = bootScanner.RunAll(&bootSt);

        all.insert(all.end(), std::make_move_iterator(iF.begin()), std::make_move_iterator(iF.end()));
        all.insert(all.end(), std::make_move_iterator(mF.begin()), std::make_move_iterator(mF.end()));
        all.insert(all.end(), std::make_move_iterator(nF.begin()), std::make_move_iterator(nF.end()));
        all.insert(all.end(), std::make_move_iterator(pF.begin()), std::make_move_iterator(pF.end()));
        all.insert(all.end(), std::make_move_iterator(bF.begin()), std::make_move_iterator(bF.end()));
    }

    UserExclusions userExcl = LoadUserExclusions(exclusionsFile);
    std::unordered_map<std::wstring, std::string> exclHashCache;

    auto isExcludedByUser = [&](const antirat::Finding& f) -> bool {
        if (userExcl.paths.empty() && userExcl.hashes.empty()) return false;
        std::wstring fPathLow = antirat::ToLowerW(f.file_path);
        std::wstring fTargLow = antirat::ToLowerW(antirat::Utf8ToWide(f.target));
        for (const auto& ex : userExcl.paths) {
            if (!fPathLow.empty() && (fPathLow == ex || fPathLow.rfind(ex + L"\\", 0) == 0)) {
                return true;
            }
            if (fTargLow.find(ex) != std::wstring::npos) {
                return true;
            }
        }
        if (!userExcl.hashes.empty()) {
            std::wstring cand = f.file_path;
            if (cand.empty()) {
                cand = antirat::ExtractExecutableFromCommandW(antirat::Utf8ToWide(f.target));
            }
            if (!cand.empty()) {
                std::wstring candKey = antirat::ToLowerW(cand);
                auto it = exclHashCache.find(candKey);
                std::string digest;
                if (it != exclHashCache.end()) {
                    digest = it->second;
                } else {
                    std::error_code ec;
                    if (std::filesystem::is_regular_file(cand, ec)) {
                        digest = antirat::ToLowerA(antirat::Sha256File(cand));
                    }
                    exclHashCache[candKey] = digest;
                }
                if (!digest.empty() && userExcl.hashes.count(digest) > 0) {
                    return true;
                }
            }
        }
        return false;
    };

    std::vector<antirat::Finding> filtered;
    for (auto& f : all) {
        if (static_cast<int>(f.severity) >= static_cast<int>(minSeverity) && !isExcludedByUser(f)) {
            filtered.push_back(std::move(f));
        }
    }

    std::sort(filtered.begin(), filtered.end(), [](const antirat::Finding& a, const antirat::Finding& b) {
        return static_cast<int>(a.severity) > static_cast<int>(b.severity);
    });

    auto t1 = std::chrono::steady_clock::now();
    double elapsedSec = std::chrono::duration<double>(t1 - t0).count();

    if (filtered.empty()) {
        std::cout << "\n\033[92m[+] Угроз RAT (порог >= " << antirat::SeverityToString(minSeverity)
                  << ") не обнаружено. Время: " << elapsedSec << " сек.\033[0m\n";
    } else {
        std::cout << "\n[!] Обнаружено угроз RAT: " << filtered.size()
                  << " (время сканирования: " << elapsedSec << " сек.)\n\n";
        for (size_t i = 0; i < filtered.size(); ++i) {
            const auto& f = filtered[i];
            std::cout << "  " << (i + 1) << ". " << ColorForSeverity(f.severity)
                      << "[" << antirat::SeverityToString(f.severity) << "]\033[0m "
                      << "(" << antirat::CategoryToString(f.category) << ") " << f.family << "\n"
                      << "      Цель:    " << f.target << "\n"
                      << "      Детали:  " << f.reason << "\n\n";
        }
    }

    std::vector<antirat::RemediationRecord> remResults;
    if (modeClean && !filtered.empty()) {
        std::vector<antirat::Finding> toRemediate = filtered;
        if (!targetsFile.empty() && std::filesystem::exists(targetsFile)) {
            std::unordered_set<std::string> allowedTargets;
            std::ifstream tf(targetsFile);
            std::string line;
            while (std::getline(tf, line)) {
                while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
                if (!line.empty()) allowedTargets.insert(line);
            }
            toRemediate.clear();
            for (const auto& f : filtered) {
                if (allowedTargets.count(f.target) > 0) {
                    toRemediate.push_back(f);
                }
            }
        }

        bool proceed = autoYes;
        if (!proceed && !toRemediate.empty()) {
            std::cout << "Обезвредить выбранные угрозы и переместить файлы в карантин? [y/N]: ";
            std::string ans;
            std::getline(std::cin, ans);
            ans = antirat::ToLowerA(ans);
            proceed = (ans == "y" || ans == "yes");
        }
        if (proceed && !toRemediate.empty()) {
            std::cout << "\n[*] Нейтрализация обнаруженных угроз RAT...\n";
            remResults = remediator.ExecuteBatch(toRemediate);
            for (const auto& r : remResults) {
                std::cout << "  [" << (r.success ? "\033[92mOK\033[0m" : "\033[91mFAIL\033[0m")
                          << "] " << r.target << " -> " << r.detail << "\n";
            }
            bool hasBootItems = false;
            for (const auto& f : toRemediate) {
                if (f.category == antirat::Category::BOOTKIT_INTEGRITY) {
                    hasBootItems = true;
                    break;
                }
            }
            if (modeBootRemediate || hasBootItems) {
                std::vector<std::string> bootLogs;
                bool bOk = antirat::BootkitScanner::RemediateWithReboot(
                    toRemediate, modeBootRemediate && triggerReboot, modeBootRemediate && forceWinRe, bootLogs, &yara);
                for (const auto& bl : bootLogs) {
                    std::cout << "  " << bl << "\n";
                    remResults.push_back({"BootIntegrity", "Bootkit.Remediation", bOk, bl});
                }
            }
        }
    }

    if (!reportPath.empty()) {
        std::ofstream rep(reportPath);
        if (rep) {
            rep << "{\n  \"engine\": \"AntiRAT v1.2\""
                << ",\n  \"elevated\": " << (elevated ? "true" : "false")
                << ",\n  \"elapsed_sec\": " << elapsedSec
                << ",\n  \"checked_count\": " << checkedCount
                << ",\n  \"rat_yara_rules\": " << yara.RuleCount()
                << ",\n  \"findings\": [\n";
            for (size_t i = 0; i < filtered.size(); ++i) {
                const auto& f = filtered[i];
                rep << "    {\"severity\": \"" << antirat::SeverityToString(f.severity)
                    << "\", \"category\": \"" << antirat::CategoryToString(f.category)
                    << "\", \"family\": \"" << antirat::JsonEscape(f.family)
                    << "\", \"target\": \"" << antirat::JsonEscape(f.target)
                    << "\", \"pid\": " << f.pid
                    << ", \"file_path\": \"" << antirat::JsonEscape(antirat::WideToUtf8(f.file_path))
                    << "\", \"reason\": \"" << antirat::JsonEscape(f.reason) << "\"}"
                    << (i + 1 < filtered.size() ? "," : "") << "\n";
            }
            rep << "  ],\n  \"remediation\": [\n";
            for (size_t i = 0; i < remResults.size(); ++i) {
                const auto& r = remResults[i];
                rep << "    {\"target\": \"" << antirat::JsonEscape(r.target)
                    << "\", \"family\": \"" << antirat::JsonEscape(r.family)
                    << "\", \"success\": " << (r.success ? "true" : "false")
                    << ", \"detail\": \"" << antirat::JsonEscape(r.detail) << "\"}"
                    << (i + 1 < remResults.size() ? "," : "") << "\n";
            }
            rep << "  ]\n}\n";
            std::cout << "[+] JSON-отчёт сохранён: " << antirat::WideToUtf8(reportPath.wstring()) << "\n";
        }
    }

    return 0;
}
