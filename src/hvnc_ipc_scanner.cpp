#include "hvnc_ipc_scanner.hpp"
#include "pe_trust.hpp"
#include <winternl.h>
#include <tlhelp32.h>
#include <regex>
#include <set>
#include <unordered_map>

namespace antirat {

namespace {

struct SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX {
    PVOID Object;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR HandleValue;
    ULONG GrantedAccess;
    USHORT CreatorBackTraceIndex;
    USHORT ObjectTypeIndex;
    ULONG HandleAttributes;
    ULONG Reserved;
};

struct SYSTEM_HANDLE_INFORMATION_EX {
    ULONG_PTR NumberOfHandles;
    ULONG_PTR Reserved;
    SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX Handles[1];
};

using FnNtQuerySystemInformation = NTSTATUS(NTAPI*)(
    ULONG SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength
);

using FnNtQueryObject = NTSTATUS(NTAPI*)(
    HANDLE Handle,
    ULONG ObjectInformationClass,
    PVOID ObjectInformation,
    ULONG ObjectInformationLength,
    PULONG ReturnLength
);

BOOL CALLBACK EnumDesktopProcW(LPWSTR lpszDesktop, LPARAM lParam) {
    auto* vec = reinterpret_cast<std::vector<std::wstring>*>(lParam);
    if (lpszDesktop) vec->emplace_back(lpszDesktop);
    return TRUE;
}

std::wstring GetProcImagePathByPid(uint32_t pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return {};
    wchar_t buf[MAX_PATH * 2]{};
    DWORD sz = MAX_PATH * 2;
    std::wstring res;
    if (QueryFullProcessImageNameW(h, 0, buf, &sz)) {
        res.assign(buf, sz);
    }
    CloseHandle(h);
    return res;
}

}

std::vector<Finding> HvncAndIpcScanner::RunAll() const {
    std::vector<Finding> out;
    ScanWindowStationDesktops(out);
    ScanNamedPipesForRatIpc(out);
    ScanLiveRatMutexes(out);
    ScanHiddenProcesses(out);
    return out;
}

void HvncAndIpcScanner::ScanWindowStationDesktops(std::vector<Finding>& out) const {
    HWINSTA hWinsta = OpenWindowStationW(L"WinSta0", FALSE, WINSTA_ENUMDESKTOPS);
    bool opened = (hWinsta != nullptr);
    if (!hWinsta) {
        hWinsta = GetProcessWindowStation();
    }
    if (!hWinsta) return;

    std::vector<std::wstring> desktops;
    EnumDesktopsW(hWinsta, EnumDesktopProcW, reinterpret_cast<LPARAM>(&desktops));
    if (opened) CloseWindowStation(hWinsta);

    static const std::set<std::wstring> legitDesktops = {
        L"default", L"disconnect", L"winlogon", L"screen-saver"
    };

    for (const auto& d : desktops) {
        std::wstring low = ToLowerW(d);
        if (legitDesktops.count(low) > 0) continue;

        bool knownRatHvnc = (low.find(L"hvnc") != std::wstring::npos ||
                             low.find(L"purehvnc") != std::wstring::npos ||
                             low.find(L"venom") != std::wstring::npos ||
                             low.find(L"xworm") != std::wstring::npos ||
                             low.find(L"remcos") != std::wstring::npos ||
                             low.find(L"async") != std::wstring::npos ||
                             low.find(L"pulsar") != std::wstring::npos ||
                             low.find(L"quasar") != std::wstring::npos ||
                             low.find(L"xenorat") != std::wstring::npos ||
                             low.find(L"dcrat") != std::wstring::npos ||
                             low.find(L"darkcrystal") != std::wstring::npos ||
                             low == L"hidden" || low.find(L"hidden_") != std::wstring::npos);
        if (!knownRatHvnc) continue;

        Finding f;
        f.category = Category::HVNC_HIDDEN_DESKTOP;
        f.severity = Severity::CRITICAL;
        f.family = "RAT.HVNC.ActiveHiddenDesktop";
        f.target = "WinSta0\\" + WideToUtf8(d);
        f.reason = "Обнаружен скрытый рабочий стол HVNC в сессии WinSta0: " + WideToUtf8(d);
        out.push_back(std::move(f));
    }
}

void HvncAndIpcScanner::ScanNamedPipesForRatIpc(std::vector<Finding>& out) const {
    WIN32_FIND_DATAW fd{};
    HANDLE hFind = FindFirstFileW(L"\\\\.\\pipe\\*", &fd);
    if (hFind == INVALID_HANDLE_VALUE) return;

    static const std::vector<std::pair<std::regex, std::string>> pipeRules = {
        {std::regex(XOR_A(R"(^webrat_abe_[0-9]+$)"), std::regex::icase), "WebRAT_v2.AppBoundEncryption_InjectPipe"},
        {std::regex(XOR_A(R"(^(p3inject|rosen_).*)"), std::regex::icase), "Rosen.Crypter.NamedPipeInjection"},
        {std::regex(XOR_A(R"(.*(xworm|remcos|asyncrat|quasar|venomrat|xenorat|dcrat|njrat|pulsarrat|liberium|liberix|sheetrat|purehvnc|orcus|nanocore|boratrat|bitrat|sectop|arechclient).*)"), std::regex::icase), "RAT.NamedPipe_IPC"},
        {std::regex(R"(^(msagent_[0-9a-f]+|postex_[0-9a-f]+|status_[0-9a-f]+|msse-[0-9]+-server)$)", std::regex::icase), "CobaltStrike.BeaconPipe"},
        {std::regex(R"(^(badger_[0-9a-f]+|havoc_[0-9a-f]+|adaptix_[0-9a-f]+)$)", std::regex::icase), "C2Framework.AgentPipe"},
        {std::regex(R"(^ANTIRAT_SELFTEST_RAT_PIPE$)", std::regex::icase), "AntiRAT.SelfTest.Pipe"}
    };

    DWORD myPid = GetCurrentProcessId();
    do {
        std::wstring pipeName = fd.cFileName;
        std::string pipeUtf8 = WideToUtf8(pipeName);

        for (const auto& [rx, fam] : pipeRules) {
            if (std::regex_match(pipeUtf8, rx)) {
                std::wstring fullPipe = L"\\\\.\\pipe\\" + pipeName;
                ULONG ownerPid = 0;
                HANDLE hPipe = CreateFileW(fullPipe.c_str(), FILE_READ_ATTRIBUTES,
                                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
                if (hPipe != INVALID_HANDLE_VALUE) {
                    GetNamedPipeServerProcessId(hPipe, &ownerPid);
                    CloseHandle(hPipe);
                }
                if (ownerPid == myPid) break;

                std::wstring ownerPath = ownerPid ? GetProcImagePathByPid((uint32_t)ownerPid) : L"";
                Finding f;
                f.category = Category::RAT_MUTEX_OR_PIPE;
                f.severity = Severity::CRITICAL;
                f.family = fam;
                f.target = "\\\\.\\pipe\\" + pipeUtf8 + (ownerPid ? " (PID " + std::to_string(ownerPid) + ")" : "");
                f.reason = "Активный именованный канал межпроцессного обмена RAT" +
                           (ownerPath.empty() ? "" : ": " + WideToUtf8(ownerPath));
                f.pid = (uint32_t)ownerPid;
                if (!ownerPath.empty() && !IsVerifiedSystemBinary(ownerPath)) {
                    f.file_path = ownerPath;
                }
                out.push_back(std::move(f));
                break;
            }
        }
    } while (FindNextFileW(hFind, &fd));

    FindClose(hFind);
}

void HvncAndIpcScanner::ScanLiveRatMutexes(std::vector<Finding>& out) const {
    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    auto pNtQuerySys = reinterpret_cast<FnNtQuerySystemInformation>(
        reinterpret_cast<void*>(GetProcAddress(hNtdll, "NtQuerySystemInformation"))
    );
    auto pNtQueryObj = reinterpret_cast<FnNtQueryObject>(
        reinterpret_cast<void*>(GetProcAddress(hNtdll, "NtQueryObject"))
    );
    if (!pNtQuerySys || !pNtQueryObj) return;

    HANDLE hDummyMutex = CreateMutexW(nullptr, FALSE, nullptr);
    if (!hDummyMutex) return;

    ULONG bufSize = 2 * 1024 * 1024;
    std::vector<uint8_t> buf(bufSize);
    ULONG retLen = 0;
    NTSTATUS st = 0;
    while ((st = pNtQuerySys(64, buf.data(), bufSize, &retLen)) == (NTSTATUS)0xC0000004L) {
        bufSize = std::max<ULONG>(bufSize * 2, retLen + 65536);
        if (bufSize > 64 * 1024 * 1024) {
            CloseHandle(hDummyMutex);
            return;
        }
        buf.resize(bufSize);
    }
    if (st != 0) {
        CloseHandle(hDummyMutex);
        return;
    }

    auto* info = reinterpret_cast<const SYSTEM_HANDLE_INFORMATION_EX*>(buf.data());
    DWORD myPid = GetCurrentProcessId();
    USHORT mutantTypeIdx = 0xFFFF;

    for (ULONG_PTR i = 0; i < info->NumberOfHandles; ++i) {
        if (info->Handles[i].UniqueProcessId == myPid &&
            info->Handles[i].HandleValue == reinterpret_cast<ULONG_PTR>(hDummyMutex)) {
            mutantTypeIdx = info->Handles[i].ObjectTypeIndex;
            break;
        }
    }
    CloseHandle(hDummyMutex);
    if (mutantTypeIdx == 0xFFFF) return;

    static const std::vector<std::pair<std::regex, std::string>> mutexSignatures = {
        {std::regex(XOR_A(R"(^WEBR_[0-9A-Za-z]{6,24}(_wd)?$)")), "WebRAT_v2.Mutex"},
        {std::regex(XOR_A(R"(.*(Liberium|Liberix|NonEuclid|ShadowRoot|SheetRAT).*)"), std::regex::icase), "Liberium_SheetRAT.Mutex"},
        {std::regex(XOR_A(R"(.*(Mutex_RemWatchdog|Remcos_Mutex|Remcos[-_]).*)"), std::regex::icase), "Remcos.Mutex"},
        {std::regex(XOR_A(R"(.*(AsyncMutex_|AsyncRAT).*)"), std::regex::icase), "AsyncRAT.Mutex"},
        {std::regex(XOR_A(R"(.*(Quasar_Mutex_|Pulsar_Mutex_|VenomRAT).*)"), std::regex::icase), "Quasar_Pulsar_Venom.Mutex"},
        {std::regex(XOR_A(R"(.*(DcRatMutex|DCRAT).*)"), std::regex::icase), "DCRat.Mutex"},
        {std::regex(XOR_A(R"(.*(PureHVNC|OrcusRAT|NanoCore|BoratRat|BitRAT|SectopRAT|ArechClient).*)"), std::regex::icase), "Modern.RAT.Mutex"},
        {std::regex(XOR_A(R"(.*(XWorm|XenoRAT|NjRAT|LimeRAT|Warzone).*)"), std::regex::icase), "Known.RAT.Mutex"},
        {std::regex(XOR_A(R"(^OpenRatInst$)")), "OpenRAT.Mutex"},
        {std::regex(XOR_A(R"(^WinHostService_.{1,40}$)")), "Bat_sRAT_Vanish.Mutex"},
        {std::regex(XOR_A(R"(^(Global\\|Local\\)?GomoRat_(ExplorerReset|UM2?|U)$)"), std::regex::icase), "GomoRAT_LiberiumRecode.IPC"},
        {std::regex(XOR_A(R"(^(Global\\|Local\\)?CatCryptMutex$)"), std::regex::icase), "CatLocker_Winlocker.Mutex"},
        {std::regex(XOR_A(R"(^stadrmoOn1$)")), "PureRAT_v4.Mutex"},
        {std::regex(R"(.*ANTIRAT_SELFTEST_RAT_MUTEX.*)", std::regex::icase), "AntiRAT.SelfTest.Mutex"}
    };

    std::unordered_map<uint32_t, HANDLE> procHandles;
    std::set<std::string> reported;

    for (ULONG_PTR i = 0; i < info->NumberOfHandles; ++i) {
        const auto& hEntry = info->Handles[i];
        if (hEntry.ObjectTypeIndex != mutantTypeIdx) continue;
        uint32_t pid = static_cast<uint32_t>(hEntry.UniqueProcessId);
        if (pid <= 4 || pid == myPid) continue;

        HANDLE hOwner = nullptr;
        auto it = procHandles.find(pid);
        if (it == procHandles.end()) {
            hOwner = OpenProcess(PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
            procHandles[pid] = hOwner;
        } else {
            hOwner = it->second;
        }
        if (!hOwner) continue;

        HANDLE hDup = nullptr;
        if (!DuplicateHandle(hOwner, reinterpret_cast<HANDLE>(hEntry.HandleValue),
                             GetCurrentProcess(), &hDup, SYNCHRONIZE, FALSE, 0)) {
            continue;
        }

        uint8_t nameBuf[1024]{};
        ULONG nameRet = 0;
        if (pNtQueryObj(hDup, 1, nameBuf, sizeof(nameBuf) - 2, &nameRet) == 0) {
            auto* ustr = reinterpret_cast<const UNICODE_STRING*>(nameBuf);
            if (ustr->Buffer && ustr->Length > 0) {
                std::wstring fullMutant(ustr->Buffer, ustr->Length / sizeof(wchar_t));
                size_t slash = fullMutant.rfind(L'\\');
                std::wstring shortName = (slash != std::wstring::npos) ? fullMutant.substr(slash + 1) : fullMutant;
                std::string shortUtf8 = WideToUtf8(shortName);

                for (const auto& [rx, fam] : mutexSignatures) {
                    if (std::regex_match(shortUtf8, rx)) {
                        std::string key = std::to_string(pid) + ":" + shortUtf8;
                        if (reported.insert(key).second) {
                            std::wstring pPath = GetProcImagePathByPid(pid);
                            Finding f;
                            f.category = Category::RAT_MUTEX_OR_PIPE;
                            f.severity = Severity::CRITICAL;
                            f.family = fam;
                            f.target = (pPath.empty() ? "PID " + std::to_string(pid) : WideToUtf8(pPath)) +
                                       " [Mutex: " + shortUtf8 + "]";
                            f.reason = "Обнаружен активный мьютекс RAT: " + WideToUtf8(fullMutant);
                            f.pid = pid;
                            if (!pPath.empty() && !IsVerifiedSystemBinary(pPath)) f.file_path = pPath;
                            out.push_back(std::move(f));
                        }
                        break;
                    }
                }
            }
        }
        CloseHandle(hDup);
    }

    for (auto& [pid, h] : procHandles) {
        if (h) CloseHandle(h);
    }
}

void HvncAndIpcScanner::ScanHiddenProcesses(std::vector<Finding>& out) const {
    auto takeSnapPids = []() -> std::set<uint32_t> {
        std::set<uint32_t> pids;
        HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (hSnap == INVALID_HANDLE_VALUE) return pids;
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(hSnap, &pe)) {
            do {
                pids.insert(pe.th32ProcessID);
            } while (Process32NextW(hSnap, &pe));
        }
        CloseHandle(hSnap);
        return pids;
    };

    std::set<uint32_t> snap1 = takeSnapPids();
    if (snap1.empty()) return;

    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    auto pNtQuerySys = reinterpret_cast<FnNtQuerySystemInformation>(
        reinterpret_cast<void*>(GetProcAddress(hNtdll, "NtQuerySystemInformation"))
    );
    if (!pNtQuerySys) return;

    ULONG sysSz = 512 * 1024;
    std::vector<uint8_t> sysBuf(sysSz);
    ULONG retLen = 0;
    NTSTATUS st = 0;
    while ((st = pNtQuerySys(5, sysBuf.data(), sysSz, &retLen)) == (NTSTATUS)0xC0000004L) {
        sysSz = std::max<ULONG>(sysSz * 2, retLen + 65536);
        if (sysSz > 32 * 1024 * 1024) return;
        sysBuf.resize(sysSz);
    }
    if (st != 0) return;

    std::vector<uint32_t> cands;
    size_t off = 0;
    while (off + sizeof(SYSTEM_PROCESS_INFORMATION) <= sysBuf.size()) {
        const auto* spi = reinterpret_cast<const SYSTEM_PROCESS_INFORMATION*>(sysBuf.data() + off);
        uint32_t pid = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(spi->UniqueProcessId));
        if (pid > 4 && snap1.count(pid) == 0) {
            HANDLE hP = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
            if (hP) {
                DWORD ec = 0;
                if (GetExitCodeProcess(hP, &ec) && ec == STILL_ACTIVE) {
                    cands.push_back(pid);
                }
                CloseHandle(hP);
            }
        }
        if (spi->NextEntryOffset == 0) break;
        off += spi->NextEntryOffset;
    }
    if (cands.empty()) return;

    std::set<uint32_t> snap2 = takeSnapPids();
    for (uint32_t pid : cands) {
        if (snap2.count(pid) > 0) continue;
        HANDLE hP = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (!hP) continue;
        DWORD ec = 0;
        bool alive = GetExitCodeProcess(hP, &ec) != FALSE && ec == STILL_ACTIVE;
        CloseHandle(hP);
        if (!alive) continue;

        std::wstring pPath = GetProcImagePathByPid(pid);
        Finding f;
        f.category = Category::MEMORY_INJECTION;
        f.severity = Severity::CRITICAL;
        f.family = "RAT.Rootkit.HiddenProcess";
        f.target = (pPath.empty() ? "Hidden PID " + std::to_string(pid) : WideToUtf8(pPath)) +
                   " (PID " + std::to_string(pid) + ")";
        f.reason = "Обнаружен скрытый процесс (отсутствует в списке CreateToolhelp32Snapshot — признак DKOM/руткита)";
        f.pid = pid;
        if (!pPath.empty() && !IsVerifiedSystemBinary(pPath)) f.file_path = pPath;
        out.push_back(std::move(f));
    }
}

}
