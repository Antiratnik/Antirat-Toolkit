#include "selftest.hpp"
#include "common.hpp"
#include "hvnc_ipc_scanner.hpp"
#include "mem_scanner.hpp"
#include "persistence_scanner.hpp"
#include "remediator.hpp"
#include "yara_lite.hpp"
#include <cstring>
#include <iostream>
#include <vector>

namespace antirat {

int RunMockImplantPayload() {
    const size_t regionSize = 65536;
    void* mem = VirtualAlloc(nullptr, regionSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!mem) return 1;

    HANDLE hMtx = CreateMutexW(nullptr, TRUE, L"Local\\ANTIRAT_SELFTEST_RAT_MUTEX");

    std::string p1 = "ANTIRAT_SELFTEST_";
    std::string p2 = "MALWARE_BEACON_V2";
    std::string marker = p1 + p2;
    volatile char* dst = static_cast<volatile char*>(mem) + 256;
    for (size_t i = 0; i < marker.size(); ++i) {
        dst[i] = marker[i];
    }

    HANDLE hReady = OpenEventW(EVENT_MODIFY_STATE, FALSE, L"Local\\AntiRATSelfTestReady");
    if (hReady) {
        SetEvent(hReady);
        CloseHandle(hReady);
    }

    Sleep(120000);
    if (hMtx) CloseHandle(hMtx);
    VirtualFree(mem, 0, MEM_RELEASE);
    return 0;
}

int RunLiveSelfTest(const std::filesystem::path& self_exe,
                    const std::filesystem::path& rules_dir,
                    const std::filesystem::path& quarantine_dir) {
    std::cout << "[*] Запуск интеграционной самопроверки AntiRAT...\n";

    std::filesystem::path tempDir = ExpandEnvW(L"%TEMP%");
    std::filesystem::path testBin = tempDir / L"antirat_selftest_target.exe";
    std::error_code ec;
    std::filesystem::copy_file(self_exe, testBin, std::filesystem::copy_options::overwrite_existing, ec);
    if (ec) {
        std::cout << "[-] Не удалось подготовить тестовый файл в %TEMP%: " << ec.message() << "\n";
        return 1;
    }

    const wchar_t* runSubkey = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    const wchar_t* runValName = L"AntiRAT_SelfTest";
    std::wstring cmdLine = L"\"" + testBin.wstring() + L"\" --mock-implant ANTIRAT_SELFTEST";

    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, runSubkey, 0, KEY_SET_VALUE, &hKey) == ERROR_SUCCESS) {
        RegSetValueExW(hKey, runValName, 0, REG_SZ,
                       reinterpret_cast<const BYTE*>(cmdLine.c_str()),
                       static_cast<DWORD>((cmdLine.size() + 1) * sizeof(wchar_t)));
        RegCloseKey(hKey);
    }

    HANDLE hReady = CreateEventW(nullptr, TRUE, FALSE, L"Local\\AntiRATSelfTestReady");

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    std::wstring spawnCmd = L"\"" + testBin.wstring() + L"\" --mock-implant";

    if (!CreateProcessW(testBin.c_str(), spawnCmd.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        std::cout << "[-] Не удалось запустить тестовый процесс.\n";
        if (hReady) CloseHandle(hReady);
        std::filesystem::remove(testBin, ec);
        return 1;
    }
    CloseHandle(pi.hThread);
    uint32_t spawnedPid = pi.dwProcessId;

    if (hReady) {
        WaitForSingleObject(hReady, 8000);
        CloseHandle(hReady);
    }
    std::cout << "[+] Тестовый процесс активен в %TEMP% (PID " << spawnedPid << "), маркер записан в ОЗУ.\n";

    YaraEngine yara;
    size_t loaded = yara.LoadRulesFromDirectory(rules_dir);
    std::cout << "[*] Скомпилировано YARA-правил RAT: " << yara.RuleCount() << " (внешних: " << loaded << ")\n";

    MemoryAndProcessScanner memScanner(yara);
    HvncAndIpcScanner ipcScanner;
    PersistenceScanner persistScanner(yara);

    auto memFindings = memScanner.ScanAllProcesses(true);
    auto ipcFindings = ipcScanner.RunAll();
    auto perFindings = persistScanner.RunAll(false);

    std::vector<Finding> testFindings;
    bool caughtInRam = false;
    bool caughtMutex = false;
    bool caughtInReg = false;

    for (const auto& f : memFindings) {
        if (f.pid == spawnedPid) {
            caughtInRam = true;
            testFindings.push_back(f);
        }
    }
    for (const auto& f : ipcFindings) {
        if (f.pid == spawnedPid) {
            caughtMutex = true;
            testFindings.push_back(f);
        }
    }
    for (const auto& f : perFindings) {
        if (f.reg_value == runValName) {
            caughtInReg = true;
            testFindings.push_back(f);
        }
    }

    std::cout << "[*] Детект в памяти процесса (PID " << spawnedPid << "): "
              << (caughtInRam ? "ОБНАРУЖЕНО" : "ПРОПУЩЕНО") << "\n";
    std::cout << "[*] Детект ядерного мьютекса RAT:         "
              << (caughtMutex ? "ОБНАРУЖЕНО" : "ПРОПУЩЕНО") << "\n";
    std::cout << "[*] Детект автозагрузки HKCU\\Run:         "
              << (caughtInReg ? "ОБНАРУЖЕНО" : "ПРОПУЩЕНО") << "\n";

    if (testFindings.empty()) {
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hProcess);
        std::filesystem::remove(testBin, ec);
        return 1;
    }

    Remediator remediator(quarantine_dir);
    auto remLogs = remediator.ExecuteBatch(testFindings);
    for (const auto& r : remLogs) {
        std::cout << "    [" << (r.success ? "OK" : "FAIL") << "] " << r.target << " -> " << r.detail << "\n";
    }

    DWORD waitRes = WaitForSingleObject(pi.hProcess, 2000);
    CloseHandle(pi.hProcess);

    bool procDead = (waitRes == WAIT_OBJECT_0);
    bool fileGone = !std::filesystem::exists(testBin);

    std::cout << "[*] Проверка после нейтрализации:\n"
              << "    - Процесс заморожен и завершён: " << (procDead ? "ДА" : "НЕТ") << "\n"
              << "    - Файл изолирован в карантин:   " << (fileGone ? "ДА" : "НЕТ") << "\n";

    if (caughtInRam && caughtMutex && caughtInReg && procDead && fileGone) {
        std::cout << "\033[92m[+] САМОПРОВЕРКА ПРОЙДЕНА УСПЕШНО.\033[0m\n";
        return 0;
    }

    std::cout << "\033[91m[-] САМОПРОВЕРКА НЕ ПРОЙДЕНА.\033[0m\n";
    return 1;
}

}
