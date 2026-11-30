#include "remediator.hpp"
#include "mem_scanner.hpp"
#include "pe_trust.hpp"
#include <aclapi.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <dpapi.h>
#include <objbase.h>
#include <wbemidl.h>
#include <tlhelp32.h>
#include <chrono>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <random>
#include <set>
#include <sstream>

namespace antirat {

namespace {

using FnNtSuspendProcess = LONG(NTAPI*)(HANDLE ProcessHandle);
using FnNtSetInformationProcess = LONG(NTAPI*)(HANDLE ProcessHandle, ULONG ProcessInformationClass, PVOID ProcessInformation, ULONG ProcessInformationLength);

void TransformLegacyQuarantineBuffer(std::vector<uint8_t>& data) {
    for (size_t i = 0; i < data.size(); ++i) {
        uint8_t k = static_cast<uint8_t>(0xA7u ^ ((i * 31u) & 0xFFu));
        data[i] ^= k;
    }
}

void ApplyKeyedStreamXor(uint8_t* data, size_t len, const uint8_t key[32]) {
    uint8_t blockInput[40]{};
    std::memcpy(blockInput, key, 32);
    uint64_t counter = 0;
    size_t offset = 0;
    while (offset < len) {
        std::memcpy(blockInput + 32, &counter, sizeof(counter));
        std::string hexDigest = Sha256Bytes(blockInput, sizeof(blockInput));
        uint8_t keystream[32]{};
        for (size_t b = 0; b < 32 && b * 2 + 1 < hexDigest.size(); ++b) {
            auto hv = [](char c) -> uint8_t {
                if (c >= '0' && c <= '9') return (uint8_t)(c - '0');
                if (c >= 'a' && c <= 'f') return (uint8_t)(c - 'a' + 10);
                if (c >= 'A' && c <= 'F') return (uint8_t)(c - 'A' + 10);
                return 0;
            };
            keystream[b] = (uint8_t)((hv(hexDigest[b * 2]) << 4) | hv(hexDigest[b * 2 + 1]));
        }
        size_t chunk = std::min<size_t>(32, len - offset);
        for (size_t i = 0; i < chunk; ++i) {
            data[offset + i] ^= keystream[i];
        }
        offset += chunk;
        ++counter;
    }
}

bool GenerateCsprngBytes(uint8_t* out, size_t len) {
    return BCryptGenRandom(nullptr, out, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
}

bool DpapiProtectBytes(const uint8_t* data, size_t len, std::vector<uint8_t>& outBlob) {
    DATA_BLOB inBlob{};
    inBlob.pbData = const_cast<BYTE*>(data);
    inBlob.cbData = static_cast<DWORD>(len);
    DATA_BLOB out{};
    if (!CryptProtectData(&inBlob, L"AntiRAT_ARQ3", nullptr, nullptr, nullptr,
                          CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN, &out)) {
        return false;
    }
    outBlob.assign(out.pbData, out.pbData + out.cbData);
    LocalFree(out.pbData);
    return !outBlob.empty();
}

bool DpapiUnprotectBytes(const uint8_t* blob, size_t len, std::vector<uint8_t>& outPlain) {
    DATA_BLOB inBlob{};
    inBlob.pbData = const_cast<BYTE*>(blob);
    inBlob.cbData = static_cast<DWORD>(len);
    DATA_BLOB out{};
    if (!CryptUnprotectData(&inBlob, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) {
        return false;
    }
    outPlain.assign(out.pbData, out.pbData + out.cbData);
    LocalFree(out.pbData);
    return !outPlain.empty();
}

void GrantAdminsAndSystemDacl(const std::wstring& path) {
    PSID pAdmins = nullptr;
    PSID pSystem = nullptr;
    SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
    if (!AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                  DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &pAdmins)) {
        return;
    }
    if (!AllocateAndInitializeSid(&ntAuth, 1, SECURITY_LOCAL_SYSTEM_RID, 0, 0, 0, 0, 0, 0, 0, &pSystem)) {
        FreeSid(pAdmins);
        return;
    }
    EXPLICIT_ACCESSW ea[2]{};
    ea[0].grfAccessPermissions = GENERIC_ALL;
    ea[0].grfAccessMode = SET_ACCESS;
    ea[0].grfInheritance = NO_INHERITANCE;
    ea[0].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea[0].Trustee.ptstrName = static_cast<LPWSTR>(pAdmins);

    ea[1].grfAccessPermissions = GENERIC_ALL;
    ea[1].grfAccessMode = SET_ACCESS;
    ea[1].grfInheritance = NO_INHERITANCE;
    ea[1].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea[1].Trustee.ptstrName = static_cast<LPWSTR>(pSystem);

    PACL pAcl = nullptr;
    if (SetEntriesInAclW(2, ea, nullptr, &pAcl) == ERROR_SUCCESS && pAcl) {
        std::wstring mut = path;
        SetNamedSecurityInfoW(mut.data(), SE_FILE_OBJECT,
                              DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                              nullptr, nullptr, pAcl, nullptr);
        LocalFree(pAcl);
    }
    FreeSid(pAdmins);
    FreeSid(pSystem);
}

std::string GenerateShortId() {
    uint8_t rnd[5]{};
    if (!GenerateCsprngBytes(rnd, sizeof(rnd))) {
        static std::mt19937_64 rng(std::random_device{}());
        uint64_t v = rng();
        std::memcpy(rnd, &v, sizeof(rnd));
    }
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (uint8_t b : rnd) oss << std::setw(2) << (int)b;
    return oss.str();
}

bool IsValidHexId(const std::string& s) {
    if (s.size() < 8 || s.size() > 16) return false;
    for (unsigned char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
            return false;
        }
    }
    return true;
}

std::wstring GetSystem32BinaryPath(const wchar_t* relPath) {
    wchar_t sysDir[MAX_PATH]{};
    UINT len = GetSystemDirectoryW(sysDir, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) return {};
    return (std::filesystem::path(sysDir) / relPath).wstring();
}

std::string CurrentUtcIso() {
    auto now = std::chrono::system_clock::now();
    std::time_t t = std::chrono::system_clock::to_time_t(now);
    std::tm gmt{};
    gmtime_s(&gmt, &t);
    std::ostringstream oss;
    oss << std::put_time(&gmt, "%Y-%m-%dT%H:%M:%SZ");
    return oss.str();
}

std::string ExtractJsonField(const std::string& line, const std::string& key) {
    std::string pat = "\"" + key + "\":\"";
    size_t p = line.find(pat);
    if (p == std::string::npos) return {};
    p += pat.size();
    std::string out;
    for (size_t i = p; i < line.size(); ++i) {
        if (line[i] == '\\' && i + 1 < line.size()) {
            char n = line[++i];
            if (n == 'n') out.push_back('\n');
            else if (n == 'r') out.push_back('\r');
            else if (n == 't') out.push_back('\t');
            else out.push_back(n);
        } else if (line[i] == '"') {
            break;
        } else {
            out.push_back(line[i]);
        }
    }
    return out;
}

bool RunSilentExecutableW(const std::wstring& exePath, std::wstring cmdline, DWORD timeout_ms = 8000) {
    if (exePath.empty() || !std::filesystem::exists(exePath)) return false;
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(exePath.c_str(), cmdline.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        return false;
    }
    WaitForSingleObject(pi.hProcess, timeout_ms);
    DWORD exitCode = 1;
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return exitCode == 0;
}

}

Remediator::Remediator(const std::filesystem::path& quarantine_dir)
    : qdir_(quarantine_dir), manifest_path_(quarantine_dir / "manifest.jsonl") {
    std::error_code ec;
    std::filesystem::create_directories(qdir_, ec);
}

void Remediator::AppendManifestLine(const std::string& json_line) {
    std::ofstream out(manifest_path_, std::ios::app);
    if (out) out << json_line << "\n";
}

std::vector<RemediationRecord> Remediator::ExecuteBatch(const std::vector<Finding>& findings) {
    std::vector<RemediationRecord> logs;
    if (findings.empty()) return logs;

    size_t totalSteps = std::max<size_t>(1, findings.size() + 2);
    size_t curStep = 0;
    auto emitCleanProgress = [&](const std::string& label) {
        if (curStep < totalSteps) ++curStep;
        std::cout << "[CLEAN_PROGRESS] " << curStep << "/" << totalSteps << " " << label << "\n";
    };

    std::set<uint32_t> targetPids;
    for (const auto& f : findings) {
        if (f.pid != 0 && f.pid != GetCurrentProcessId()) {
            targetPids.insert(f.pid);
        }
    }

    if (!targetPids.empty()) {
        emitCleanProgress("Заморозка и остановка процессов угроз...");
        auto allProcs = EnumerateProcessesWithCmdline();
        bool added = true;
        while (added) {
            added = false;
            for (const auto& p : allProcs) {
                if (targetPids.count(p.ppid) > 0 && targetPids.count(p.pid) == 0 && p.pid != GetCurrentProcessId()) {
                    targetPids.insert(p.pid);
                    added = true;
                }
            }
        }

        HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
        auto pNtSuspend = reinterpret_cast<FnNtSuspendProcess>(
            reinterpret_cast<void*>(GetProcAddress(hNtdll, "NtSuspendProcess"))
        );
        auto pNtSetInfo = reinterpret_cast<FnNtSetInformationProcess>(
            reinterpret_cast<void*>(GetProcAddress(hNtdll, "NtSetInformationProcess"))
        );

        struct ProcHandleEntry {
            uint32_t pid;
            HANDLE h;
            bool disarmedBsod;
        };
        std::vector<ProcHandleEntry> openHandles;

        for (uint32_t pid : targetPids) {
            HANDLE h = OpenProcess(PROCESS_SUSPEND_RESUME | PROCESS_SET_INFORMATION | PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pid);
            bool hasSetInfo = (h != nullptr);
            if (!h) {
                h = OpenProcess(PROCESS_SUSPEND_RESUME | PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pid);
            }
            if (h) {
                if (pNtSuspend) pNtSuspend(h);
                bool disarmed = false;
                if (hasSetInfo && pNtSetInfo) {
                    ULONG breakOff = 0;
                    if (pNtSetInfo(h, 29, &breakOff, sizeof(breakOff)) == 0) {
                        disarmed = true;
                    }
                }
                openHandles.push_back({pid, h, disarmed});
            }
        }

        for (auto& entry : openHandles) {
            BOOL killed = TerminateProcess(entry.h, 1);
            if (killed) WaitForSingleObject(entry.h, 2000);
            CloseHandle(entry.h);
            std::string note = killed
                ? (std::string("Процесс заморожен") +
                   (entry.disarmedBsod ? ", снята ядерная BSOD-защита" : "") +
                   " и завершён")
                : "Не удалось завершить процесс";
            logs.push_back({"PID " + std::to_string(entry.pid), "ProcessTreeKill", killed != FALSE, note});
        }
    }

    std::set<std::wstring> handledServices;
    for (const auto& f : findings) {
        if (!f.service_name.empty() && handledServices.insert(f.service_name).second) {
            emitCleanProgress("Удаление службы: " + WideToUtf8(f.service_name));
            std::string msg;
            bool ok = StopAndDeleteService(f.service_name, msg);
            logs.push_back({WideToUtf8(f.service_name), f.family, ok, msg});
        }
    }

    std::set<std::wstring> handledTasks;
    for (const auto& f : findings) {
        if (!f.task_name.empty() && handledTasks.insert(ToLowerW(f.task_name)).second) {
            emitCleanProgress("Удаление задачи: " + WideToUtf8(f.task_name));
            std::string msg;
            bool ok = DeleteScheduledTask(f.task_name, msg);
            logs.push_back({"Task " + WideToUtf8(f.task_name), f.family, ok, msg});
        }
    }

    for (const auto& f : findings) {
        if (f.category == Category::WMI_SUBSCRIPTION && !f.wmi_object_path.empty()) {
            emitCleanProgress("Очистка WMI-подписки...");
            std::string msg;
            bool ok = DeleteWmiSubscription(f.wmi_object_path, msg);
            logs.push_back({f.target, f.family, ok, msg});
        } else if (f.category == Category::DEFENDER_TAMPER) {
            emitCleanProgress("Удаление исключения Defender...");
            std::string msg;
            bool ok = CleanDefenderExclusion(f, msg);
            logs.push_back({f.target, f.family, ok, msg});
        } else if ((f.category == Category::REGISTRY_PERSIST ||
                    f.category == Category::COM_UAC_HIJACK ||
                    f.category == Category::SYSTEM_POLICY_SABOTAGE) && !f.reg_subkey.empty()) {
            emitCleanProgress("Очистка реестра: " + WideToUtf8(f.reg_value.empty() ? f.reg_subkey : f.reg_value));
            std::string msg;
            bool ok = CleanRegistryFinding(f, msg);
            logs.push_back({f.target, f.family, ok, msg});
        } else if (f.category == Category::HOSTS_HIJACK) {
            emitCleanProgress("Очистка файла hosts...");
            std::string msg;
            bool ok = CleanHostsFinding(f, msg);
            logs.push_back({f.target, f.family, ok, msg});
        }
    }

    std::set<std::wstring> handledUsbRoots;
    for (const auto& f : findings) {
        if (!f.unhide_dir_path.empty() && handledUsbRoots.insert(ToLowerW(f.unhide_dir_path)).second) {
            emitCleanProgress("Восстановление скрытых папок...");
            std::string msg;
            bool ok = UnhideUsbDirectories(f.unhide_dir_path, msg);
            logs.push_back({WideToUtf8(f.unhide_dir_path), f.family, ok, msg});
        }
    }

    std::set<std::wstring> handledFiles;
    auto queueFile = [&](const std::wstring& path, const std::string& fam) {
        if (path.empty()) return;
        if (IsLegitWindowsSystemPath(path)) {
            TrustStatus tr = VerifyFileTrust(path);
            if (tr == TrustStatus::TRUSTED_MICROSOFT || tr == TrustStatus::TRUSTED_THIRD_PARTY) return;
        }
        if (!handledFiles.insert(ToLowerW(path)).second) return;
        emitCleanProgress("Изоляция в карантин: " + WideToUtf8(std::filesystem::path(path).filename().wstring()));
        std::string msg;
        bool ok = QuarantineFile(path, fam, msg);
        logs.push_back({WideToUtf8(path), fam, ok, msg});
    };

    for (const auto& f : findings) {
        if (f.category == Category::HOSTS_HIJACK) continue;
        if (f.family == "RAT.DiscordClientInjection" && !f.file_path.empty()) {
            std::string qmsg;
            bool ok = QuarantineFile(f.file_path, f.family, qmsg);
            HANDLE hClean = CreateFileW(f.file_path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                                        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
            if (hClean != INVALID_HANDLE_VALUE) {
                const char cleanBody[] = "module.exports = require('./core.asar');\n";
                DWORD wr = 0;
                WriteFile(hClean, cleanBody, sizeof(cleanBody) - 1, &wr, nullptr);
                CloseHandle(hClean);
                qmsg += " + восстановлен чистый loader Discord";
            }
            logs.push_back({WideToUtf8(f.file_path), f.family, ok, qmsg});
            continue;
        }
        queueFile(f.file_path, f.family);
        queueFile(f.secondary_file_path, f.family);
    }

    for (const auto& f : findings) {
        if (f.file_path.empty()) continue;
        std::filesystem::path parentDir = std::filesystem::path(f.file_path).parent_path();
        std::wstring parentLow = ToLowerW(parentDir.wstring());
        if (parentLow == L"c:\\programdata\\microsoft\\runtimebroker" ||
            (parentLow.size() > 8 && parentLow.rfind(L"\\appdata\\local\\svchost") == parentLow.size() - 22)) {
            std::error_code ec;
            if (std::filesystem::exists(parentDir, ec) && std::filesystem::is_empty(parentDir, ec)) {
                std::filesystem::remove(parentDir, ec);
            }
        }
    }

    bool hasWinlocker = false;
    for (const auto& f : findings) {
        if (f.category == Category::WINLOCKER_THREAT) {
            hasWinlocker = true;
            break;
        }
    }
    if (hasWinlocker) {
        std::vector<std::string> repLogs;
        int nRep = RepairBrokenWindowsPolicies(repLogs);
        if (nRep > 0) {
            logs.push_back({"Winlocker.SystemRepair", "PolicyAndShellRepair", true,
                            "Восстановлены политики/оболочка после блокировщика (" + std::to_string(nRep) + ")"});
        }
    }

    return logs;
}

bool Remediator::CleanDefenderExclusion(const Finding& f, std::string& msg) {
    bool regRemoved = false;
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, f.reg_subkey.c_str(), 0, KEY_SET_VALUE, &hKey) == ERROR_SUCCESS) {
        if (RegDeleteValueW(hKey, f.reg_value.c_str()) == ERROR_SUCCESS) {
            regRemoved = true;
        }
        RegCloseKey(hKey);
    }

    std::wstring psFlag = L"-ExclusionPath";
    if (f.defender_excl_kind == L"Process") psFlag = L"-ExclusionProcess";
    else if (f.defender_excl_kind == L"Extension") psFlag = L"-ExclusionExtension";

    std::wstring psExe = GetSystem32BinaryPath(L"WindowsPowerShell\\v1.0\\powershell.exe");
    bool psOk = false;
    if (!psExe.empty() && !f.defender_excl_val.empty() && f.defender_excl_val.size() <= 1024) {
        struct EnvGuard {
            ~EnvGuard() { SetEnvironmentVariableW(L"ANTIRAT_EXCL_TARGET", nullptr); }
        } envCleanup;
        SetEnvironmentVariableW(L"ANTIRAT_EXCL_TARGET", f.defender_excl_val.c_str());
        std::wstring psCmd = L"\"" + psExe + L"\" -NoProfile -NonInteractive -Command \"Remove-MpPreference " +
                             psFlag + L" $env:ANTIRAT_EXCL_TARGET -ErrorAction SilentlyContinue\"";
        psOk = RunSilentExecutableW(psExe, psCmd, 10000);
    }

    if (regRemoved || psOk) {
        msg = "Вредоносное исключение Windows Defender удалено";
        return true;
    }
    msg = "Не удалось удалить исключение Defender (нужен Администратор / Tamper Protection)";
    return false;
}

bool Remediator::DeleteScheduledTask(const std::wstring& task_name, std::string& msg) {
    if (task_name.empty() || task_name.find(L'"') != std::wstring::npos ||
        task_name.find(L'\r') != std::wstring::npos || task_name.find(L'\n') != std::wstring::npos ||
        task_name.find(L"..") != std::wstring::npos) {
        msg = "Отклонено небезопасное имя задачи планировщика";
        return false;
    }

    std::wstring schtasksExe = GetSystem32BinaryPath(L"schtasks.exe");
    std::wstring cmd = L"\"" + schtasksExe + L"\" /Delete /TN \"" + task_name + L"\" /F";
    if (RunSilentExecutableW(schtasksExe, cmd, 8000)) {
        msg = "Задача планировщика успешно удалена";
        return true;
    }

    std::filesystem::path tasksRoot = L"C:\\Windows\\System32\\Tasks";
    std::filesystem::path xmlPath = tasksRoot / (task_name[0] == L'\\' ? task_name.substr(1) : task_name);
    DWORD attrs = GetFileAttributesW(xmlPath.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0) {
        std::error_code ec;
        if (std::filesystem::remove(xmlPath, ec)) {
            msg = "XML-файл задачи удалён напрямую из System32\\Tasks";
            return true;
        }
    }
    msg = "Ошибка удаления задачи планировщика (нужен Администратор)";
    return false;
}

bool Remediator::UnhideUsbDirectories(const std::wstring& usb_root, std::string& msg) {
    std::error_code ec;
    int restored = 0;
    for (const auto& entry : std::filesystem::directory_iterator(usb_root, ec)) {
        if (!entry.is_directory(ec)) continue;
        std::wstring nameLow = ToLowerW(entry.path().filename().wstring());
        if (nameLow == L"system volume information" || nameLow == L"$recycle.bin") continue;
        DWORD attrs = GetFileAttributesW(entry.path().c_str());
        if (attrs != INVALID_FILE_ATTRIBUTES &&
            (attrs & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM)) &&
            (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0) {
            DWORD cleanAttrs = attrs & ~(FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM);
            if (cleanAttrs == 0) cleanAttrs = FILE_ATTRIBUTE_NORMAL;
            if (SetFileAttributesW(entry.path().c_str(), cleanAttrs)) {
                restored++;
            }
        }
    }
    msg = "Скрытые червём папки на USB-носителе восстановлены (" + std::to_string(restored) + " шт.)";
    return true;
}

bool Remediator::QuarantineFile(const std::wstring& src_path, const std::string& family, std::string& msg) {
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (!GetFileAttributesExW(src_path.c_str(), GetFileExInfoStandard, &fad)) {
        msg = "Файл уже удалён или отсутствует";
        return true;
    }

    if (fad.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
        BOOL unlinked = (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
                            ? RemoveDirectoryW(src_path.c_str())
                            : DeleteFileW(src_path.c_str());
        msg = unlinked ? "Удалена вредоносная символьная ссылка"
                       : "Не удалось удалить символьную ссылку";
        return unlinked != FALSE;
    }

    SetFileAttributesW(src_path.c_str(), FILE_ATTRIBUTE_NORMAL);

    HANDLE hSrc = CreateFileW(src_path.c_str(), GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (hSrc == INVALID_HANDLE_VALUE) {
        GrantAdminsAndSystemDacl(src_path);
        SetFileAttributesW(src_path.c_str(), FILE_ATTRIBUTE_NORMAL);
        hSrc = CreateFileW(src_path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    }
    if (hSrc == INVALID_HANDLE_VALUE) {
        msg = "Нет доступа на чтение файла для карантина";
        return false;
    }

    BY_HANDLE_FILE_INFORMATION bhfi{};
    if (GetFileInformationByHandle(hSrc, &bhfi) && (bhfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
        CloseHandle(hSrc);
        msg = "Отклонено чтение символьной ссылки";
        return false;
    }

    LARGE_INTEGER fileSz{};
    GetFileSizeEx(hSrc, &fileSz);
    size_t saveSz = static_cast<size_t>(std::min<uint64_t>((uint64_t)std::max<LONGLONG>(0, fileSz.QuadPart), 64ULL * 1024 * 1024));
    std::vector<uint8_t> raw(saveSz);
    size_t gotTotal = 0;
    while (gotTotal < saveSz) {
        DWORD chunkGot = 0;
        DWORD want = static_cast<DWORD>(std::min<size_t>(1024 * 1024, saveSz - gotTotal));
        if (!ReadFile(hSrc, raw.data() + gotTotal, want, &chunkGot, nullptr)) {
            CloseHandle(hSrc);
            msg = "Ошибка чтения тела файла";
            return false;
        }
        if (chunkGot == 0) break;
        gotTotal += chunkGot;
    }
    raw.resize(gotTotal);
    CloseHandle(hSrc);

    SetFileAttributesW(src_path.c_str(), FILE_ATTRIBUTE_NORMAL);

    std::string sha = Sha256Bytes(raw.data(), raw.size());
    uint8_t fileKey[32]{};
    if (!GenerateCsprngBytes(fileKey, sizeof(fileKey))) {
        msg = "Ошибка генерации криптографического ключа карантина";
        return false;
    }
    std::vector<uint8_t> dpapiKey;
    if (!DpapiProtectBytes(fileKey, sizeof(fileKey), dpapiKey) || dpapiKey.size() > 65536) {
        msg = "Ошибка защиты ключа карантина (DPAPI)";
        return false;
    }
    if (!raw.empty()) {
        ApplyKeyedStreamXor(raw.data(), raw.size(), fileKey);
    }
    SecureZeroMemory(fileKey, sizeof(fileKey));

    std::string qid = GenerateShortId();
    std::filesystem::path qfile = qdir_ / (qid + ".quar");
    std::ofstream out(qfile, std::ios::binary);
    const char magic[4] = {'A', 'R', 'Q', '3'};
    uint32_t blobLen = static_cast<uint32_t>(dpapiKey.size());
    if (!out || !out.write(magic, 4) ||
        !out.write(reinterpret_cast<const char*>(&blobLen), sizeof(blobLen)) ||
        !out.write(reinterpret_cast<const char*>(dpapiKey.data()), static_cast<std::streamsize>(dpapiKey.size())) ||
        (!raw.empty() && !out.write(reinterpret_cast<const char*>(raw.data()), static_cast<std::streamsize>(raw.size())))) {
        out.close();
        std::error_code rmEc;
        std::filesystem::remove(qfile, rmEc);
        msg = "Не удалось записать контейнер карантина";
        return false;
    }
    out.close();

    bool deletedNow = (DeleteFileW(src_path.c_str()) != FALSE);
    if (!deletedNow) {
        GrantAdminsAndSystemDacl(src_path);
        deletedNow = (DeleteFileW(src_path.c_str()) != FALSE);
    }
    if (!deletedNow) {
        std::wstring renamed = src_path + L".deleted_" + Utf8ToWide(qid);
        if (MoveFileExW(src_path.c_str(), renamed.c_str(), MOVEFILE_REPLACE_EXISTING)) {
            MoveFileExW(renamed.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
            deletedNow = true;
            msg = "Заблокированный файл обезврежен переименованием и поставлен на удаление при перезагрузке [" + qid + "]";
        } else if (MoveFileExW(src_path.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT)) {
            deletedNow = true;
            msg = "Скопирован в карантин [" + qid + "] и поставлен на удаление при перезагрузке";
        } else {
            std::error_code rmEc;
            std::filesystem::remove(qfile, rmEc);
            msg = "Не удалось удалить исходный файл (нужны права Администратора)";
            return false;
        }
    } else {
        msg = "Перемещён в зашифрованный карантин [" + qid + "]";
    }

    std::ostringstream js;
    js << "{\"id\":\"" << qid << "\",\"type\":\"file\",\"family\":\"" << JsonEscape(family)
       << "\",\"original_path\":\"" << JsonEscape(WideToUtf8(src_path))
       << "\",\"quarantine_file\":\"" << JsonEscape(WideToUtf8(qfile.wstring()))
       << "\",\"sha256\":\"" << sha << "\",\"timestamp\":\"" << CurrentUtcIso() << "\"}";
    AppendManifestLine(js.str());
    return true;
}

bool Remediator::DeleteWmiSubscription(const std::wstring& rel_path, std::string& msg) {
    HRESULT hrInit = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    bool needUninit = SUCCEEDED(hrInit);
    IWbemLocator* pLoc = nullptr;
    if (FAILED(CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER,
                                IID_IWbemLocator, reinterpret_cast<void**>(&pLoc))) || !pLoc) {
        if (needUninit) CoUninitialize();
        msg = "Ошибка инициализации COM WMI";
        return false;
    }

    IWbemServices* pSvc = nullptr;
    BSTR ns = SysAllocString(L"ROOT\\subscription");
    HRESULT hr = pLoc->ConnectServer(ns, nullptr, nullptr, nullptr, 0, nullptr, nullptr, &pSvc);
    SysFreeString(ns);

    bool ok = false;
    if (SUCCEEDED(hr) && pSvc) {
        CoSetProxyBlanket(pSvc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
                          RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
        BSTR objPath = SysAllocString(rel_path.c_str());
        if (SUCCEEDED(pSvc->DeleteInstance(objPath, 0, nullptr, nullptr))) {
            ok = true;
            msg = "Постоянная WMI-подписка RAT удалена из ROOT\\subscription";
        } else {
            msg = "Отказано в удалении WMI-подписки (нужен Администратор)";
        }
        SysFreeString(objPath);
        pSvc->Release();
    } else {
        msg = "Нет доступа к пространству ROOT\\subscription";
    }

    pLoc->Release();
    if (needUninit) CoUninitialize();
    return ok;
}

bool Remediator::CleanRegistryFinding(const Finding& f, std::string& msg) {
    HKEY root = (f.reg_hive == L"HKLM") ? HKEY_LOCAL_MACHINE : HKEY_CURRENT_USER;

    if (f.reg_delete_entire_key) {
        LONG st = RegDeleteTreeW(root, f.reg_subkey.c_str());
        if (st == ERROR_SUCCESS) {
            msg = "Удалена вредоносная ветка реестра: " + WideToUtf8(f.reg_subkey);
            return true;
        }
        msg = "Ошибка удаления ветки реестра (код " + std::to_string(st) + ")";
        return false;
    }

    if (ToLowerW(f.reg_value) == L"appinit_dlls") {
        bool anyCleaned = false;
        for (REGSAM wow : {KEY_WOW64_64KEY, KEY_WOW64_32KEY}) {
            HKEY hAi = nullptr;
            if (RegOpenKeyExW(root, f.reg_subkey.c_str(), 0, KEY_SET_VALUE | wow, &hAi) == ERROR_SUCCESS) {
                const wchar_t emptyStr[] = L"";
                DWORD zeroVal = 0;
                DWORD oneVal = 1;
                if (RegSetValueExW(hAi, L"AppInit_DLLs", 0, REG_SZ, reinterpret_cast<const BYTE*>(emptyStr), sizeof(wchar_t)) == ERROR_SUCCESS) {
                    anyCleaned = true;
                }
                RegSetValueExW(hAi, L"LoadAppInit_DLLs", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&zeroVal), sizeof(DWORD));
                RegSetValueExW(hAi, L"RequireSignedAppInit_DLLs", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&oneVal), sizeof(DWORD));
                RegCloseKey(hAi);
            }
        }
        if (anyCleaned) {
            msg = "Очищен перехват AppInit_DLLs и отключена автозагрузка неподписанных DLL (LoadAppInit_DLLs=0)";
            return true;
        }
        msg = "Отказано в очистке AppInit_DLLs (запустите от Администратора)";
        return false;
    }

    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, f.reg_subkey.c_str(), 0, KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS) {
        msg = "Отказано в доступе к ключу реестра (запустите от Администратора)";
        return false;
    }

    if (f.reg_restore_dword.has_value()) {
        DWORD v = f.reg_restore_dword.value();
        LONG st = RegSetValueExW(hKey, f.reg_value.c_str(), 0, REG_DWORD,
                                 reinterpret_cast<const BYTE*>(&v), sizeof(DWORD));
        RegCloseKey(hKey);
        if (st != ERROR_SUCCESS) {
            msg = "Не удалось восстановить системный параметр DWORD";
            return false;
        }
        msg = "Восстановлен штатный системный параметр (" + WideToUtf8(f.reg_value) + "=" + std::to_string(v) + ")";
        return true;
    }

    wchar_t oldVal[2048]{};
    DWORD sz = sizeof(oldVal) - sizeof(wchar_t);
    RegQueryValueExW(hKey, f.reg_value.c_str(), nullptr, nullptr, reinterpret_cast<LPBYTE>(oldVal), &sz);

    std::string qid = GenerateShortId();
    if (!f.reg_restore_default.empty()) {
        const std::wstring& def = f.reg_restore_default;
        LONG st = RegSetValueExW(hKey, f.reg_value.c_str(), 0, REG_SZ,
                                 reinterpret_cast<const BYTE*>(def.c_str()),
                                 static_cast<DWORD>((def.size() + 1) * sizeof(wchar_t)));
        RegCloseKey(hKey);
        if (st != ERROR_SUCCESS) {
            msg = "Не удалось восстановить эталонное значение реестра";
            return false;
        }
        msg = "Восстановлено штатное значение (" + WideToUtf8(def) + ") [" + qid + "]";
    } else {
        LONG st = RegDeleteValueW(hKey, f.reg_value.c_str());
        RegCloseKey(hKey);
        if (st != ERROR_SUCCESS) {
            msg = "Ошибка удаления параметра реестра";
            return false;
        }
        msg = "Удалён вредоносный параметр реестра [" + qid + "]";
    }

    std::ostringstream js;
    js << "{\"id\":\"" << qid << "\",\"type\":\"registry\",\"family\":\"" << JsonEscape(f.family)
       << "\",\"hive\":\"" << JsonEscape(WideToUtf8(f.reg_hive))
       << "\",\"subkey\":\"" << JsonEscape(WideToUtf8(f.reg_subkey))
       << "\",\"value_name\":\"" << JsonEscape(WideToUtf8(f.reg_value))
       << "\",\"value_data\":\"" << JsonEscape(WideToUtf8(oldVal))
       << "\",\"timestamp\":\"" << CurrentUtcIso() << "\"}";
    AppendManifestLine(js.str());
    return true;
}

bool Remediator::StopAndDeleteService(const std::wstring& svc_name, std::string& msg) {
    SC_HANDLE hSCM = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!hSCM) {
        msg = "Нет доступа к SCM";
        return false;
    }
    SC_HANDLE hSvc = OpenServiceW(hSCM, svc_name.c_str(), SERVICE_STOP | DELETE | SERVICE_QUERY_STATUS);
    if (!hSvc) {
        CloseServiceHandle(hSCM);
        msg = "Нет прав для удаления службы (нужен Администратор)";
        return false;
    }

    SERVICE_STATUS ssp{};
    ControlService(hSvc, SERVICE_CONTROL_STOP, &ssp);
    BOOL ok = DeleteService(hSvc);
    CloseServiceHandle(hSvc);
    CloseServiceHandle(hSCM);

    msg = ok ? "Служба остановлена и удалена из SCM" : "Ошибка вызова DeleteService";
    return ok != FALSE;
}

bool Remediator::CleanHostsFinding(const Finding& f, std::string& msg) {
    std::ifstream in{std::filesystem::path(f.file_path)};
    if (!in) {
        msg = "Не удалось открыть hosts";
        return false;
    }
    std::set<std::string> bad(f.bad_hosts_lines.begin(), f.bad_hosts_lines.end());
    std::vector<std::string> kept;
    std::string line, fullOrig;

    while (std::getline(in, line)) {
        fullOrig += line + "\n";
        std::string trimmed = line;
        while (!trimmed.empty() && std::isspace((unsigned char)trimmed.front())) trimmed.erase(trimmed.begin());
        while (!trimmed.empty() && std::isspace((unsigned char)trimmed.back())) trimmed.pop_back();
        if (bad.count(trimmed) == 0) {
            kept.push_back(line);
        }
    }
    in.close();

    std::string qid = GenerateShortId();
    std::ofstream bak(qdir_ / ("hosts_backup_" + qid + ".txt"));
    if (bak) bak << fullOrig;

    SetFileAttributesW(f.file_path.c_str(), FILE_ATTRIBUTE_NORMAL);
    std::ofstream out(std::filesystem::path(f.file_path), std::ios::trunc);
    if (!out) {
        msg = "Нет прав записи в hosts (запустите от Администратора)";
        return false;
    }
    for (const auto& k : kept) out << k << "\n";
    msg = "Файл hosts очищен от блокировок АВ (бэкап " + qid + ")";
    return true;
}

void Remediator::PrintQuarantineList() const {
    std::ifstream in(manifest_path_);
    if (!in) {
        std::cout << "[*] Карантин пуст.\n";
        return;
    }
    std::string line;
    int count = 0;
    while (std::getline(in, line)) {
        if (line.empty() || line.size() > 16384) continue;
        count++;
        std::string id   = ExtractJsonField(line, "id");
        std::string type = ExtractJsonField(line, "type");
        std::string fam  = ExtractJsonField(line, "family");
        std::string ts   = ExtractJsonField(line, "timestamp");
        std::string orig = ExtractJsonField(line, "original_path");
        if (orig.empty()) {
            orig = ExtractJsonField(line, "hive") + "\\" +
                   ExtractJsonField(line, "subkey") + "\\" +
                   ExtractJsonField(line, "value_name");
        }
        std::cout << "  ID: " << id << " | Тип: " << type << " | Угроза: " << fam << "\n"
                  << "      Объект: " << orig << "\n"
                  << "      Время:  " << ts << "\n\n";
    }
    if (count == 0) std::cout << "[*] Карантин пуст.\n";
}

bool Remediator::RestoreById(const std::string& id, std::string& out_msg) {
    if (!IsValidHexId(id)) {
        out_msg = "Недопустимый идентификатор карантина";
        return false;
    }

    std::ifstream in(manifest_path_);
    if (!in) {
        out_msg = "Манифест карантина не найден";
        return false;
    }
    std::vector<std::string> remaining;
    std::string targetLine;
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty() || line.size() > 16384) continue;
        if (ExtractJsonField(line, "id") == id) targetLine = line;
        else remaining.push_back(line);
    }
    in.close();

    if (targetLine.empty()) {
        out_msg = "Запись с ID " + id + " не найдена";
        return false;
    }

    std::string type = ExtractJsonField(targetLine, "type");
    if (type == "file") {
        std::filesystem::path qpath = qdir_ / (id + ".quar");
        std::wstring origWide = Utf8ToWide(ExtractJsonField(targetLine, "original_path"));
        if (origWide.empty() || origWide.find(L"..") != std::wstring::npos || IsLegitWindowsSystemPath(origWide)) {
            out_msg = "Восстановление в защищённый системный каталог заблокировано";
            return false;
        }
        std::filesystem::path opath(origWide);

        std::ifstream qf(qpath, std::ios::binary | std::ios::ate);
        if (!qf) {
            out_msg = "Контейнер .quar отсутствует на диске";
            return false;
        }
        std::streamsize sz = qf.tellg();
        if (sz < 0 || sz > 70 * 1024 * 1024) {
            out_msg = "Повреждённый контейнер карантина";
            return false;
        }
        qf.seekg(0, std::ios::beg);
        std::vector<uint8_t> buf((size_t)sz);
        if (sz > 0) qf.read(reinterpret_cast<char*>(buf.data()), sz);
        qf.close();

        std::vector<uint8_t> plain;
        if (buf.size() >= 8 && std::memcmp(buf.data(), "ARQ3", 4) == 0) {
            uint32_t blobLen = 0;
            std::memcpy(&blobLen, buf.data() + 4, 4);
            if (blobLen == 0 || blobLen > 65536 || 8ULL + blobLen > buf.size()) {
                out_msg = "Повреждён заголовок DPAPI-контейнера ARQ3";
                return false;
            }
            std::vector<uint8_t> keyVec;
            if (!DpapiUnprotectBytes(buf.data() + 8, blobLen, keyVec) || keyVec.size() != 32) {
                out_msg = "Не удалось расшифровать ключ карантина (DPAPI)";
                return false;
            }
            plain.assign(buf.begin() + 8 + blobLen, buf.end());
            if (!plain.empty()) {
                ApplyKeyedStreamXor(plain.data(), plain.size(), keyVec.data());
            }
            SecureZeroMemory(keyVec.data(), keyVec.size());
        } else if (buf.size() >= 36 && std::memcmp(buf.data(), "ARQ2", 4) == 0) {
            uint8_t fileKey[32]{};
            std::memcpy(fileKey, buf.data() + 4, 32);
            plain.assign(buf.begin() + 36, buf.end());
            if (!plain.empty()) {
                ApplyKeyedStreamXor(plain.data(), plain.size(), fileKey);
            }
        } else {
            plain = std::move(buf);
            TransformLegacyQuarantineBuffer(plain);
        }

        std::string expectedSha = ExtractJsonField(targetLine, "sha256");
        if (expectedSha.size() == 64) {
            std::string actualSha = Sha256Bytes(plain.data(), plain.size());
            if (actualSha != expectedSha) {
                out_msg = "Нарушена целостность контейнера карантина (SHA-256 не совпадает)";
                return false;
            }
        }

        std::error_code ec;
        std::filesystem::create_directories(opath.parent_path(), ec);
        DWORD parentAttrs = GetFileAttributesW(opath.parent_path().c_str());
        if (parentAttrs != INVALID_FILE_ATTRIBUTES && (parentAttrs & FILE_ATTRIBUTE_REPARSE_POINT)) {
            out_msg = "Целевая директория является символьной ссылкой — восстановление прервано";
            return false;
        }

        HANDLE hOut = CreateFileW(opath.c_str(), GENERIC_WRITE, 0, nullptr,
                                  CREATE_NEW, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (hOut == INVALID_HANDLE_VALUE) {
            out_msg = "Файл уже существует или нет прав записи: " + WideToUtf8(opath.wstring());
            return false;
        }
        DWORD written = 0;
        bool writeOk = plain.empty() || (WriteFile(hOut, plain.data(), (DWORD)plain.size(), &written, nullptr) && written == plain.size());
        CloseHandle(hOut);
        if (!writeOk) {
            DeleteFileW(opath.c_str());
            out_msg = "Ошибка записи при восстановлении файла";
            return false;
        }

        std::filesystem::remove(qpath, ec);
        out_msg = "Файл восстановлен: " + WideToUtf8(opath.wstring());
    } else if (type == "registry") {
        std::wstring hive   = Utf8ToWide(ExtractJsonField(targetLine, "hive"));
        std::wstring subkey = Utf8ToWide(ExtractJsonField(targetLine, "subkey"));
        std::wstring vname  = Utf8ToWide(ExtractJsonField(targetLine, "value_name"));
        std::wstring vdata  = Utf8ToWide(ExtractJsonField(targetLine, "value_data"));
        HKEY root = (hive == L"HKLM") ? HKEY_LOCAL_MACHINE : HKEY_CURRENT_USER;
        HKEY hKey = nullptr;
        if (RegOpenKeyExW(root, subkey.c_str(), 0, KEY_SET_VALUE, &hKey) != ERROR_SUCCESS) {
            out_msg = "Не удалось открыть раздел реестра для восстановления";
            return false;
        }
        RegSetValueExW(hKey, vname.c_str(), 0, REG_SZ,
                       reinterpret_cast<const BYTE*>(vdata.c_str()),
                       static_cast<DWORD>((vdata.size() + 1) * sizeof(wchar_t)));
        RegCloseKey(hKey);
        out_msg = "Запись реестра восстановлена: " + WideToUtf8(hive + L"\\" + subkey + L"\\" + vname);
    } else {
        out_msg = "Неподдерживаемый тип объекта";
        return false;
    }

    std::ofstream mf(manifest_path_, std::ios::trunc);
    for (const auto& r : remaining) mf << r << "\n";
    return true;
}

int Remediator::RepairBrokenWindowsPolicies(std::vector<std::string>& out_logs) {
    int fixed = 0;
    struct PolicyDwordFix {
        HKEY root;
        const wchar_t* rootName;
        const wchar_t* subkey;
        std::wstring valName;
        DWORD desiredVal;
        bool removeInstead;
        const char* label;
    };

    static const PolicyDwordFix fixes[] = {
        {HKEY_CURRENT_USER,  L"HKCU", L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",   XOR_W(L"DisableTaskMgr"),       0, true,  "Разблокирован Диспетчер задач (HKCU)"},
        {HKEY_LOCAL_MACHINE, L"HKLM", L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",   XOR_W(L"DisableTaskMgr"),       0, true,  "Разблокирован Диспетчер задач (HKLM)"},
        {HKEY_CURRENT_USER,  L"HKCU", L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",   XOR_W(L"DisableRegistryTools"), 0, true,  "Разблокирован редактор реестра regedit (HKCU)"},
        {HKEY_LOCAL_MACHINE, L"HKLM", L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",   XOR_W(L"DisableRegistryTools"), 0, true,  "Разблокирован редактор реестра regedit (HKLM)"},
        {HKEY_CURRENT_USER,  L"HKCU", L"Software\\Policies\\Microsoft\\Windows\\System",                   XOR_W(L"DisableCMD"),           0, true,  "Разблокирована командная строка cmd.exe (HKCU)"},
        {HKEY_LOCAL_MACHINE, L"HKLM", L"Software\\Policies\\Microsoft\\Windows\\System",                   XOR_W(L"DisableCMD"),           0, true,  "Разблокирована командная строка cmd.exe (HKLM)"},
        {HKEY_CURRENT_USER,  L"HKCU", L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", L"NoRun",                0, true,  "Восстановлено меню Выполнить Win+R"},
        {HKEY_CURRENT_USER,  L"HKCU", L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", L"NoFolderOptions",      0, true,  "Восстановлены параметры папок Проводника"},
        {HKEY_CURRENT_USER,  L"HKCU", L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", L"NoControlPanel",       0, true,  "Разблокирована Панель управления / Параметры"},
        {HKEY_CURRENT_USER,  L"HKCU", L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", L"NoViewContextMenu",    0, true,  "Восстановлено контекстное меню рабочего стола"},
        {HKEY_CURRENT_USER,  L"HKCU", L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",   L"DisableLockWorkstation",0, true,  "Разблокирована блокировка сеанса Win+L"},
        {HKEY_CURRENT_USER,  L"HKCU", L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",   L"DisableChangePassword", 0, true,  "Разблокирована смена пароля Windows"},
        {HKEY_LOCAL_MACHINE, L"HKLM", L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",   L"HideFastUserSwitching", 0, true,  "Восстановлено переключение пользователей"},
        {HKEY_CURRENT_USER,  L"HKCU", L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", L"NoLogoff",             0, true,  "Восстановлен выход из системы (Logoff)"},
        {HKEY_CURRENT_USER,  L"HKCU", L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", L"NoClose",              0, true,  "Восстановлены кнопки выключения и перезагрузки"},
        {HKEY_CURRENT_USER,  L"HKCU", L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", L"DisallowRun",          0, true,  "Снят запрет запуска приложений (DisallowRun HKCU)"},
        {HKEY_CURRENT_USER,  L"HKCU", L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", L"RestrictRun",          0, true,  "Снят белый список запуска (RestrictRun HKCU)"},
        {HKEY_LOCAL_MACHINE, L"HKLM", L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",   L"EnableLUA",            1, false, "Восстановлен контроль учётных записей UAC (EnableLUA=1)"},
        {HKEY_LOCAL_MACHINE, L"HKLM", L"SOFTWARE\\Policies\\Microsoft\\Windows Defender",                  L"DisableAntiSpyware",   0, true,  "Снята блокировка Windows Defender (DisableAntiSpyware)"},
    };

    for (const auto& fx : fixes) {
        if (fx.root == HKEY_LOCAL_MACHINE && !IsProcessElevated()) continue;
        HKEY hKey = nullptr;
        if (RegOpenKeyExW(fx.root, fx.subkey, 0, KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS) {
            continue;
        }
        DWORD cur = 0, sz = sizeof(cur), tp = 0;
        if (RegQueryValueExW(hKey, fx.valName.c_str(), nullptr, &tp, reinterpret_cast<LPBYTE>(&cur), &sz) == ERROR_SUCCESS &&
            tp == REG_DWORD && cur != fx.desiredVal) {
            LONG rc = fx.removeInstead
                ? RegDeleteValueW(hKey, fx.valName.c_str())
                : RegSetValueExW(hKey, fx.valName.c_str(), 0, REG_DWORD, reinterpret_cast<const BYTE*>(&fx.desiredVal), sizeof(DWORD));
            if (rc == ERROR_SUCCESS) {
                ++fixed;
                out_logs.push_back(fx.label);
            }
        }
        RegCloseKey(hKey);
    }

    if (IsProcessElevated()) {
        HKEY hExe = nullptr;
        if (RegOpenKeyExW(HKEY_CLASSES_ROOT, L".exe", 0, KEY_READ | KEY_SET_VALUE, &hExe) == ERROR_SUCCESS) {
            wchar_t val[256]{};
            DWORD sz = sizeof(val) - sizeof(wchar_t), tp = 0;
            if (RegQueryValueExW(hExe, nullptr, nullptr, &tp, reinterpret_cast<LPBYTE>(val), &sz) == ERROR_SUCCESS &&
                tp == REG_SZ && ToLowerW(val) != L"exefile") {
                const wchar_t def[] = L"exefile";
                if (RegSetValueExW(hExe, nullptr, 0, REG_SZ, reinterpret_cast<const BYTE*>(def), sizeof(def)) == ERROR_SUCCESS) {
                    ++fixed;
                    out_logs.push_back("Восстановлена системная ассоциация файлов .exe");
                }
            }
            RegCloseKey(hExe);
        }
        HKEY hCmd = nullptr;
        if (RegOpenKeyExW(HKEY_CLASSES_ROOT, L"exefile\\shell\\open\\command", 0, KEY_READ | KEY_SET_VALUE, &hCmd) == ERROR_SUCCESS) {
            wchar_t val[512]{};
            DWORD sz = sizeof(val) - sizeof(wchar_t), tp = 0;
            if (RegQueryValueExW(hCmd, nullptr, nullptr, &tp, reinterpret_cast<LPBYTE>(val), &sz) == ERROR_SUCCESS &&
                tp == REG_SZ && std::wstring(val) != L"\"%1\" %*") {
                const wchar_t def[] = L"\"%1\" %*";
                if (RegSetValueExW(hCmd, nullptr, 0, REG_SZ, reinterpret_cast<const BYTE*>(def), sizeof(def)) == ERROR_SUCCESS) {
                    ++fixed;
                    out_logs.push_back("Восстановлена команда запуска исполняемых файлов exefile");
                }
            }
            RegCloseKey(hCmd);
        }

        const wchar_t* wlSubkey = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon";
        HKEY hWlLm = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, wlSubkey, 0, KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY, &hWlLm) == ERROR_SUCCESS) {
            wchar_t shVal[512]{};
            DWORD ssz = sizeof(shVal) - sizeof(wchar_t), stp = 0;
            if (RegQueryValueExW(hWlLm, L"Shell", nullptr, &stp, reinterpret_cast<LPBYTE>(shVal), &ssz) == ERROR_SUCCESS && stp == REG_SZ) {
                std::wstring shLow = ToLowerW(shVal);
                if (shLow != L"explorer.exe" && shLow != L"c:\\windows\\explorer.exe") {
                    const wchar_t defShell[] = L"explorer.exe";
                    if (RegSetValueExW(hWlLm, L"Shell", 0, REG_SZ, reinterpret_cast<const BYTE*>(defShell), sizeof(defShell)) == ERROR_SUCCESS) {
                        ++fixed;
                        out_logs.push_back("Восстановлен системный Winlogon\\Shell (explorer.exe)");
                    }
                }
            }
            wchar_t uiVal[512]{};
            DWORD usz = sizeof(uiVal) - sizeof(wchar_t), utp = 0;
            if (RegQueryValueExW(hWlLm, L"Userinit", nullptr, &utp, reinterpret_cast<LPBYTE>(uiVal), &usz) == ERROR_SUCCESS && utp == REG_SZ) {
                std::wstring uiLow = ToLowerW(uiVal);
                if (uiLow != L"c:\\windows\\system32\\userinit.exe," && uiLow != L"c:\\windows\\system32\\userinit.exe") {
                    const wchar_t defUi[] = L"C:\\Windows\\system32\\userinit.exe,";
                    if (RegSetValueExW(hWlLm, L"Userinit", 0, REG_SZ, reinterpret_cast<const BYTE*>(defUi), sizeof(defUi)) == ERROR_SUCCESS) {
                        ++fixed;
                        out_logs.push_back("Восстановлен системный Winlogon\\Userinit");
                    }
                }
            }
            RegCloseKey(hWlLm);
        }
        HKEY hCtrl = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control", 0, KEY_READ | KEY_WRITE | KEY_WOW64_64KEY, &hCtrl) == ERROR_SUCCESS) {
            HKEY hTestSb = nullptr;
            bool hasSafeBoot = (RegOpenKeyExW(hCtrl, L"SafeBoot", 0, KEY_READ, &hTestSb) == ERROR_SUCCESS);
            if (hTestSb) RegCloseKey(hTestSb);
            HKEY hBakSb = nullptr;
            bool hasUxbak = (RegOpenKeyExW(hCtrl, XOR_W(L"SafeBoot.uxbak").c_str(), 0, KEY_READ, &hBakSb) == ERROR_SUCCESS);
            if (hBakSb) RegCloseKey(hBakSb);
            if (!hasSafeBoot && hasUxbak) {
                using FnRegRenameKey = LONG(WINAPI*)(HKEY, LPCWSTR, LPCWSTR);
                if (HMODULE hAdv = GetModuleHandleW(L"advapi32.dll")) {
                    auto pRename = reinterpret_cast<FnRegRenameKey>(reinterpret_cast<void*>(GetProcAddress(hAdv, "RegRenameKey")));
                    if (pRename && pRename(hCtrl, XOR_W(L"SafeBoot.uxbak").c_str(), L"SafeBoot") == ERROR_SUCCESS) {
                        ++fixed;
                        out_logs.push_back("Восстановлен переименованный раздел SafeBoot (безопасный режим Windows)");
                    }
                }
            }
            RegCloseKey(hCtrl);
        }
    }

    HKEY hWlCu = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", 0, KEY_READ | KEY_SET_VALUE, &hWlCu) == ERROR_SUCCESS) {
        if (RegQueryValueExW(hWlCu, L"Shell", nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
            if (RegDeleteValueW(hWlCu, L"Shell") == ERROR_SUCCESS) {
                ++fixed;
                out_logs.push_back("Удалена подмена HKCU\\Winlogon\\Shell");
            }
        }
        DWORD ars = 1, arsSz = sizeof(ars), arsTp = 0;
        if (RegQueryValueExW(hWlCu, L"AutoRestartShell", nullptr, &arsTp, reinterpret_cast<LPBYTE>(&ars), &arsSz) == ERROR_SUCCESS &&
            arsTp == REG_DWORD && ars == 0) {
            if (RegDeleteValueW(hWlCu, L"AutoRestartShell") == ERROR_SUCCESS) {
                ++fixed;
                out_logs.push_back("Удалена блокировка автоперезапуска проводника (AutoRestartShell=0)");
            }
        }
        RegCloseKey(hWlCu);
    }

    bool explorerRunningInSession = false;
    DWORD selfSession = 0;
    ProcessIdToSessionId(GetCurrentProcessId(), &selfSession);
    HANDLE hExpSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hExpSnap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(hExpSnap, &pe)) {
            do {
                if (_wcsicmp(pe.szExeFile, L"explorer.exe") == 0) {
                    DWORD pSid = 0;
                    if (ProcessIdToSessionId(pe.th32ProcessID, &pSid) && pSid == selfSession) {
                        explorerRunningInSession = true;
                        break;
                    }
                }
            } while (Process32NextW(hExpSnap, &pe));
        }
        CloseHandle(hExpSnap);
    }

    const std::wstring trayCls = XOR_W(L"Shell_TrayWnd");
    HWND hTray = FindWindowW(trayCls.c_str(), nullptr);
    if (hTray && !IsWindowVisible(hTray)) {
        ShowWindow(hTray, SW_SHOW);
        ++fixed;
        out_logs.push_back("Отображена скрытая панель задач Проводника");
    } else if (!explorerRunningInSession && !hTray && !GetShellWindow()) {
        wchar_t winDir[MAX_PATH]{};
        if (GetWindowsDirectoryW(winDir, MAX_PATH) > 0) {
            std::wstring expPath = std::wstring(winDir) + L"\\explorer.exe";
            STARTUPINFOW si{};
            si.cb = sizeof(si);
            PROCESS_INFORMATION pi{};
            if (CreateProcessW(expPath.c_str(), nullptr, nullptr, nullptr, FALSE, 0, nullptr, winDir, &si, &pi)) {
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                ++fixed;
                out_logs.push_back("Перезапущена оболочка рабочего стола explorer.exe");
            }
        }
    }
    return fixed;
}

}
