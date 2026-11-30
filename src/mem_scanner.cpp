#include "mem_scanner.hpp"
#include "pe_trust.hpp"
#include "structural_detector.hpp"
#include <psapi.h>
#include <tlhelp32.h>
#include <winternl.h>
#include <atomic>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <mutex>
#include <regex>
#include <set>
#include <sstream>
#include <thread>
#include <unordered_map>

namespace antirat {

namespace {

using FnNtQueryInformationProcess = NTSTATUS(NTAPI*)(
    HANDLE ProcessHandle,
    PROCESSINFOCLASS ProcessInformationClass,
    PVOID ProcessInformation,
    ULONG ProcessInformationLength,
    PULONG ReturnLength
);

FnNtQueryInformationProcess GetNtQueryInfoProc() {
    static auto fn = reinterpret_cast<FnNtQueryInformationProcess>(
        reinterpret_cast<void*>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess"))
    );
    return fn;
}

std::wstring ReadRemoteUnicodeString(HANDLE hProc, const UNICODE_STRING& ustr) {
    if (ustr.Length == 0 || ustr.Length > 32768 || !ustr.Buffer) return {};
    std::wstring s(ustr.Length / sizeof(wchar_t), L'\0');
    SIZE_T got = 0;
    if (!ReadProcessMemory(hProc, ustr.Buffer, s.data(), ustr.Length, &got)) return {};
    return s;
}

void ReadRemoteProcessPebStrings(HANDLE hProc, std::wstring& out_cmd, std::wstring& out_desktop) {
    auto pNtQuery = GetNtQueryInfoProc();
    if (!pNtQuery) return;

    PROCESS_BASIC_INFORMATION pbi{};
    ULONG retLen = 0;
    if (pNtQuery(hProc, ProcessBasicInformation, &pbi, sizeof(pbi), &retLen) != 0 || !pbi.PebBaseAddress) {
        return;
    }

    PEB peb{};
    SIZE_T bytesRead = 0;
    if (!ReadProcessMemory(hProc, pbi.PebBaseAddress, &peb, sizeof(peb), &bytesRead) || !peb.ProcessParameters) {
        return;
    }

    RTL_USER_PROCESS_PARAMETERS params{};
    if (ReadProcessMemory(hProc, peb.ProcessParameters, &params, sizeof(params), &bytesRead)) {
        out_cmd = ReadRemoteUnicodeString(hProc, params.CommandLine);
    }

    if constexpr (sizeof(void*) == 8) {
        UNICODE_STRING deskUs{};
        const uint8_t* deskPtr = reinterpret_cast<const uint8_t*>(peb.ProcessParameters) + 0xC0;
        if (ReadProcessMemory(hProc, deskPtr, &deskUs, sizeof(deskUs), &bytesRead)) {
            out_desktop = ReadRemoteUnicodeString(hProc, deskUs);
        }
    }
}

bool QueryProcessIsCriticalBSOD(HANDLE hProc) {
    auto pNtQuery = GetNtQueryInfoProc();
    if (!pNtQuery) return false;
    ULONG isCritical = 0;
    ULONG retLen = 0;
    NTSTATUS st = pNtQuery(hProc, static_cast<PROCESSINFOCLASS>(29), &isCritical, sizeof(isCritical), &retLen);
    return (st == 0 && isCritical != 0);
}

size_t GetLocalExportOffset(const wchar_t* dllName, const char* funcName) {
    HMODULE hMod = GetModuleHandleW(dllName);
    bool loadedTemp = false;
    if (!hMod) {
        hMod = LoadLibraryExW(dllName, nullptr, DONT_RESOLVE_DLL_REFERENCES);
        loadedTemp = (hMod != nullptr);
    }
    if (!hMod) return 0;
    void* fnAddr = reinterpret_cast<void*>(GetProcAddress(hMod, funcName));
    size_t offset = 0;
    if (fnAddr) {
        offset = static_cast<const uint8_t*>(fnAddr) - reinterpret_cast<const uint8_t*>(hMod);
    }
    if (loadedTemp) FreeLibrary(hMod);
    return offset;
}

size_t GetDiskExportOffset(const wchar_t* dllPath, const char* funcName) {
    std::ifstream f(dllPath, std::ios::binary | std::ios::ate);
    if (!f) return 0;
    std::streamsize fsz = f.tellg();
    if (fsz < 0x400 || fsz > 32 * 1024 * 1024) return 0;
    f.seekg(0, std::ios::beg);
    std::vector<uint8_t> buf(static_cast<size_t>(fsz));
    if (!f.read(reinterpret_cast<char*>(buf.data()), fsz)) return 0;

    if (buf[0] != 'M' || buf[1] != 'Z') return 0;
    uint32_t lfanew = 0;
    std::memcpy(&lfanew, buf.data() + 0x3C, 4);
    if (lfanew < 0x40 || lfanew + 0x120 > buf.size()) return 0;
    uint32_t peSig = 0;
    std::memcpy(&peSig, buf.data() + lfanew, 4);
    if (peSig != IMAGE_NT_SIGNATURE) return 0;

    IMAGE_FILE_HEADER fh{};
    std::memcpy(&fh, buf.data() + lfanew + 4, sizeof(fh));
    uint16_t optMagic = 0;
    std::memcpy(&optMagic, buf.data() + lfanew + 24, 2);

    uint32_t expRva = 0;
    uint32_t expSz = 0;
    size_t ddOff = (optMagic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) ? (lfanew + 24 + 112) : (lfanew + 24 + 96);
    if (optMagic != IMAGE_NT_OPTIONAL_HDR64_MAGIC && optMagic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) return 0;
    if (ddOff + 8 > buf.size()) return 0;
    std::memcpy(&expRva, buf.data() + ddOff, 4);
    std::memcpy(&expSz, buf.data() + ddOff + 4, 4);
    if (expRva == 0 || expSz < sizeof(IMAGE_EXPORT_DIRECTORY)) return 0;

    size_t secOff = lfanew + 24 + fh.SizeOfOptionalHeader;
    if (secOff + fh.NumberOfSections * sizeof(IMAGE_SECTION_HEADER) > buf.size()) return 0;
    const auto* secs = reinterpret_cast<const IMAGE_SECTION_HEADER*>(buf.data() + secOff);

    auto rvaToFile = [&](uint32_t rva) -> size_t {
        for (uint16_t i = 0; i < fh.NumberOfSections; ++i) {
            uint32_t va = secs[i].VirtualAddress;
            uint32_t span = std::max(secs[i].SizeOfRawData, secs[i].Misc.VirtualSize);
            if (rva >= va && rva < va + span) {
                size_t fo = static_cast<size_t>(secs[i].PointerToRawData) + (rva - va);
                if (fo < buf.size()) return fo;
            }
        }
        return 0;
    };

    size_t expFo = rvaToFile(expRva);
    if (expFo == 0 || expFo + sizeof(IMAGE_EXPORT_DIRECTORY) > buf.size()) return 0;
    IMAGE_EXPORT_DIRECTORY ied{};
    std::memcpy(&ied, buf.data() + expFo, sizeof(ied));

    size_t namesFo = rvaToFile(ied.AddressOfNames);
    size_t ordsFo = rvaToFile(ied.AddressOfNameOrdinals);
    size_t funcsFo = rvaToFile(ied.AddressOfFunctions);
    if (!namesFo || !ordsFo || !funcsFo || ied.NumberOfNames > 32768) return 0;
    if (namesFo + ied.NumberOfNames * 4 > buf.size() || ordsFo + ied.NumberOfNames * 2 > buf.size()) return 0;

    for (uint32_t i = 0; i < ied.NumberOfNames; ++i) {
        uint32_t nameRva = 0;
        std::memcpy(&nameRva, buf.data() + namesFo + i * 4, 4);
        size_t nFo = rvaToFile(nameRva);
        if (nFo == 0 || nFo + 64 > buf.size()) continue;
        if (std::strncmp(reinterpret_cast<const char*>(buf.data() + nFo), funcName, 63) == 0) {
            uint16_t ord = 0;
            std::memcpy(&ord, buf.data() + ordsFo + i * 2, 2);
            if (ord >= ied.NumberOfFunctions || funcsFo + (ord + 1) * 4 > buf.size()) return 0;
            uint32_t fnRva = 0;
            std::memcpy(&fnRva, buf.data() + funcsFo + ord * 4, 4);
            if (fnRva >= expRva && fnRva < expRva + expSz) return 0;
            return fnRva;
        }
    }
    return 0;
}

bool IsAmsiProloguePatched(const uint8_t* b, size_t n) {
    if (n < 6) return false;
    if (b[0] == 0xB8 && b[1] == 0x57 && b[2] == 0x00 && b[3] == 0x07 && b[4] == 0x80) return true;
    if (n >= 12 && b[0] == 0xB8 && b[3] == 0x07 && b[4] == 0x80 &&
        b[5] == 0x66 && b[6] == 0xB8 && b[9] == 0xB0 && b[10] == 0x57 && (b[11] == 0xC3 || b[11] == 0xC2)) return true;
    if (b[0] == 0xC3) return true;
    if ((b[0] == 0x31 || b[0] == 0x33) && b[1] == 0xC0 && (b[2] == 0xC3 || b[2] == 0xC2)) return true;
    if (b[0] == 0x48 && (b[1] == 0x31 || b[1] == 0x33) && b[2] == 0xC0 && b[3] == 0xC3) return true;
    return false;
}

bool IsEtwEventWritePatched(const uint8_t* b, size_t n) {
    if (n < 6) return false;
    if (b[0] == 0xC3) return true;
    if ((b[0] == 0x31 || b[0] == 0x33) && b[1] == 0xC0 && (b[2] == 0xC3 || b[2] == 0xC2)) return true;
    if (b[0] == 0x48 && (b[1] == 0x31 || b[1] == 0x33) && b[2] == 0xC0 && b[3] == 0xC3) return true;
    if (b[0] == 0xB8 && b[1] == 0x00 && b[2] == 0x00 && b[3] == 0x00 && b[4] == 0x00 && b[5] == 0xC3) return true;
    return false;
}

std::string ScanBufferForRatC2Endpoint(const uint8_t* buf, size_t len) {
    auto hasSubstr = [&](const char* s) -> bool {
        size_t slen = std::strlen(s);
        if (len < slen) return false;
        size_t pos = 0;
        while (pos + slen <= len) {
            const void* p = std::memchr(buf + pos, s[0], (len - slen - pos) + 1);
            if (!p) return false;
            size_t idx = static_cast<const uint8_t*>(p) - buf;
            if (std::memcmp(buf + idx, s, slen) == 0) return true;
            pos = idx + 1;
        }
        return false;
    };

    auto extractAsciiToken = [&](const char* marker, size_t maxExtra) -> std::string {
        size_t mlen = std::strlen(marker);
        if (len < mlen + 16) return {};
        size_t pos = 0;
        while (pos + mlen + 16 <= len) {
            const void* p = std::memchr(buf + pos, marker[0], (len - mlen - pos) + 1);
            if (!p) break;
            size_t idx = static_cast<const uint8_t*>(p) - buf;
            if (std::memcmp(buf + idx, marker, mlen) == 0) {
                std::string url;
                for (size_t k = idx; k < std::min(len, idx + mlen + maxExtra); ++k) {
                    uint8_t ch = buf[k];
                    if (ch <= 0x20 || ch >= 0x7F || ch == '"' || ch == '\'' || ch == '\\') break;
                    url.push_back((char)ch);
                }
                if (url.size() >= mlen + 16) return url;
            }
            pos = idx + 1;
        }
        return {};
    };

    std::string tg = extractAsciiToken("api.telegram.org/bot", 60);
    if (!tg.empty() && tg.find(':') != std::string::npos && hasSubstr("/getUpdates") &&
        (hasSubstr("/screenshot") || hasSubstr("/shell") || hasSubstr("/webcam") || hasSubstr("/keylog"))) {
        return "Telegram Bot RAT C2 (" + tg.substr(0, 48) + "...)";
    }

    std::string gs = extractAsciiToken("sheets.googleapis.com/v4/spreadsheets/", 64);
    if (!gs.empty() && hasSubstr("iam.gserviceaccount.com")) {
        return "SheetRAT Google Sheets C2 (" + gs.substr(0, 80) + ")";
    }

    if (hasSubstr(XOR_A("/api/c2/gateway").c_str()) && hasSubstr(XOR_A("wruntime.log").c_str())) {
        return "WebRAT v2 HTTP C2 (gateway)";
    }
    std::string sl = extractAsciiToken(XOR_A("tonapi.io/v2/dns/").c_str(), 48);
    if (!sl.empty() && hasSubstr(XOR_A("/sa1at/").c_str())) {
        return "WebRAT Salat TON C2 (" + sl + ")";
    }

    if (hasSubstr(XOR_A("X-Rat-Token").c_str()) && (hasSubstr(XOR_A(".workers.dev").c_str()) || hasSubstr(XOR_A("BatRat_SecKey").c_str()))) {
        return "Bat sRAT C2 (Workers)";
    }

    if (hasSubstr(XOR_A("OpenRatInst").c_str()) && (hasSubstr(XOR_A("OpenRatCam").c_str()) || hasSubstr(XOR_A("OpenRatDisp").c_str()))) {
        return "OpenRAT Client Session";
    }

    return {};
}

bool HasValidInMemoryPEHeader(const uint8_t* buf, size_t len) {
    if (len < 0x1000) return false;
    if (buf[0] != 'M' || buf[1] != 'Z') return false;
    int32_t lfanew = 0;
    std::memcpy(&lfanew, buf + 0x3C, sizeof(lfanew));
    if (lfanew < 0x40 || lfanew > 0x400 || (size_t)lfanew + sizeof(IMAGE_NT_HEADERS64) > len) return false;
    uint32_t peSig = 0;
    std::memcpy(&peSig, buf + lfanew, sizeof(peSig));
    if (peSig != IMAGE_NT_SIGNATURE) return false;
    IMAGE_FILE_HEADER fh{};
    std::memcpy(&fh, buf + lfanew + 4, sizeof(fh));
    if (fh.Machine != IMAGE_FILE_MACHINE_AMD64 && fh.Machine != IMAGE_FILE_MACHINE_I386) return false;
    if (fh.NumberOfSections < 2 || fh.NumberOfSections > 16) return false;
    return (fh.Characteristics & IMAGE_FILE_EXECUTABLE_IMAGE) != 0;
}

bool IsStandardJitHostProcess(const std::wstring& name_low) {
    static const std::set<std::wstring> jit = {
        L"chrome.exe", L"msedge.exe", L"firefox.exe", L"brave.exe", L"opera.exe",
        L"code.exe", L"electron.exe", L"node.exe", L"bun.exe", L"deno.exe",
        L"java.exe", L"javaw.exe", L"dotnet.exe", L"powershell.exe", L"pwsh.exe",
        L"steamwebhelper.exe", L"discord.exe", L"telegram.exe",
        L"msmpeng.exe", L"securityhealthservice.exe"
    };
    return jit.count(name_low) > 0;
}

bool IsCoreWindowsProcessName(const std::wstring& name_low) {
    static const std::set<std::wstring> sysNames = {
        L"svchost.exe", L"csrss.exe", L"lsass.exe", L"smss.exe", L"wininit.exe",
        L"winlogon.exe", L"services.exe", L"explorer.exe", L"dwm.exe",
        L"taskhostw.exe", L"spoolsv.exe", L"runtimebroker.exe", L"dllhost.exe",
        L"sihost.exe", L"searchindexer.exe"
    };
    return sysNames.count(name_low) > 0;
}

bool IsSacrificialRunPeHost(const std::wstring& name_low) {
    static const std::set<std::wstring> hosts = {
        L"regasm.exe", L"installutil.exe", L"applaunch.exe", L"regsvcs.exe",
        L"vbc.exe", L"jsc.exe", L"cvtres.exe"
    };
    return hosts.count(name_low) > 0;
}

bool IsKnownHvncDesktopName(const std::wstring& subDeskLow) {
    static const std::vector<std::wstring> hvncMarkers = {
        L"hvnc", L"purehvnc", L"venom", L"xworm", L"remcos", L"async", L"pulsar",
        L"quasar", L"hidden", L"xenorat", L"dcrat", L"darkcrystal"
    };
    for (const auto& m : hvncMarkers) {
        if (subDeskLow.find(m) != std::wstring::npos) return true;
    }
    return false;
}

std::wstring DumpMemoryRegionToDisk(const std::filesystem::path& dump_dir,
                                    uint32_t pid,
                                    const void* base_addr,
                                    const uint8_t* data,
                                    size_t len) {
    if (dump_dir.empty() || len == 0) return {};
    std::error_code ec;
    std::filesystem::create_directories(dump_dir, ec);
    std::ostringstream fn;
    fn << "rat_mem_pid" << pid << "_0x" << std::hex << reinterpret_cast<uintptr_t>(base_addr) << ".dmp.bin";
    std::filesystem::path outPath = dump_dir / fn.str();
    std::ofstream out(outPath, std::ios::binary);
    if (!out) return {};
    out.write(reinterpret_cast<const char*>(data), std::min<size_t>(len, 16 * 1024 * 1024));
    return outPath.wstring();
}

std::unordered_set<uint32_t> BuildCallerProcessTreeExclusions(const std::vector<ProcessRecord>& procs) {
    std::unordered_map<uint32_t, ProcessRecord> byPid;
    for (const auto& p : procs) byPid[p.pid] = p;

    std::unordered_set<uint32_t> excluded;
    DWORD myPid = GetCurrentProcessId();
    excluded.insert(myPid);

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    uint32_t curParent = 0;
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe)) {
            do {
                if (pe.th32ProcessID == myPid) {
                    curParent = pe.th32ParentProcessID;
                    break;
                }
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
    }

    int hops = 0;
    while (curParent > 4 && hops++ < 12) {
        auto it = byPid.find(curParent);
        if (it == byPid.end()) break;
        std::wstring nLow = ToLowerW(it->second.name);
        if (nLow == L"explorer.exe" || nLow == L"services.exe" || nLow == L"wininit.exe" || nLow == L"svchost.exe") {
            break;
        }
        excluded.insert(curParent);
        curParent = it->second.ppid;
    }

    for (const auto& p : procs) {
        if (excluded.count(p.ppid) > 0 && ToLowerW(p.cmdline).find(L"--mock-implant") == std::wstring::npos) {
            excluded.insert(p.pid);
        }
    }
    return excluded;
}

}

std::vector<ProcessRecord> EnumerateProcessesWithCmdline() {
    std::vector<ProcessRecord> list;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return list;

    DWORD myPid = GetCurrentProcessId();
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);

    if (Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID == 0 || pe.th32ProcessID == 4 || pe.th32ProcessID == myPid) {
                continue;
            }
            ProcessRecord rec;
            rec.pid = pe.th32ProcessID;
            rec.ppid = pe.th32ParentProcessID;
            rec.name = pe.szExeFile;

            HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, rec.pid);
            if (!hProc) {
                hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, rec.pid);
            }
            if (hProc) {
                wchar_t pathBuf[MAX_PATH * 2]{};
                DWORD sz = MAX_PATH * 2;
                if (QueryFullProcessImageNameW(hProc, 0, pathBuf, &sz)) {
                    rec.full_path.assign(pathBuf, sz);
                }
                ReadRemoteProcessPebStrings(hProc, rec.cmdline, rec.desktop_info);
                CloseHandle(hProc);
            }
            list.push_back(std::move(rec));
        } while (Process32NextW(snap, &pe));
    }

    CloseHandle(snap);
    return list;
}

std::unordered_set<uint32_t> CollectFullscreenTopmostWindowPids() {
    struct Ctx {
        int scrW;
        int scrH;
        std::unordered_set<uint32_t> pids;
    } ctx{GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN), {}};

    if (ctx.scrW <= 0 || ctx.scrH <= 0) return {};

    EnumWindows([](HWND hwnd, LPARAM lp) -> BOOL {
        auto* c = reinterpret_cast<Ctx*>(lp);
        if (!IsWindowVisible(hwnd)) return TRUE;
        LONG_PTR exStyle = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        if ((exStyle & WS_EX_TOPMOST) == 0) return TRUE;
        RECT rc{};
        if (!GetWindowRect(hwnd, &rc)) return TRUE;
        int w = rc.right - rc.left;
        int h = rc.bottom - rc.top;
        if (w >= (c->scrW * 85) / 100 && h >= (c->scrH * 85) / 100) {
            DWORD wpid = 0;
            GetWindowThreadProcessId(hwnd, &wpid);
            if (wpid > 4) c->pids.insert(wpid);
        }
        return TRUE;
    }, reinterpret_cast<LPARAM>(&ctx));

    return ctx.pids;
}

MemoryAndProcessScanner::MemoryAndProcessScanner(const YaraEngine& yara) : yara_(yara) {}

std::vector<Finding> MemoryAndProcessScanner::ScanAllProcesses(
    bool scan_all_memory,
    const std::unordered_set<uint32_t>&,
    const std::filesystem::path& dump_dir) {

    auto procs = EnumerateProcessesWithCmdline();
    if (procs.empty()) return {};

    auto ancestorPids = BuildCallerProcessTreeExclusions(procs);
    auto topmostFullscreenPids = CollectFullscreenTopmostWindowPids();

    unsigned int numThreads = std::clamp(std::thread::hardware_concurrency(), 2u, 8u);
    std::atomic<size_t> nextIdx{0};
    std::mutex outMutex;
    std::vector<Finding> findings;

    auto worker = [&]() {
        std::vector<Finding> localFindings;
        while (true) {
            size_t idx = nextIdx.fetch_add(1);
            if (idx >= procs.size()) break;
            InspectSingleProcess(procs[idx], ancestorPids, topmostFullscreenPids, dump_dir, localFindings, scan_all_memory);
        }
        if (!localFindings.empty()) {
            std::lock_guard<std::mutex> lk(outMutex);
            findings.insert(findings.end(),
                            std::make_move_iterator(localFindings.begin()),
                            std::make_move_iterator(localFindings.end()));
        }
    };

    std::vector<std::thread> pool;
    pool.reserve(numThreads);
    for (unsigned int t = 0; t < numThreads; ++t) pool.emplace_back(worker);
    for (auto& th : pool) th.join();

    if (HMODULE hWts = LoadLibraryW(L"wtsapi32.dll")) {
        struct WTS_PROCESS_INFOW_LOCAL {
            DWORD SessionId;
            DWORD ProcessId;
            LPWSTR pProcessName;
            PSID pUserSid;
        };
        using FnWtsEnum = BOOL(WINAPI*)(HANDLE, DWORD, DWORD, WTS_PROCESS_INFOW_LOCAL**, DWORD*);
        using FnWtsFree = VOID(WINAPI*)(PVOID);
        auto pWtsEnum = reinterpret_cast<FnWtsEnum>(reinterpret_cast<void*>(GetProcAddress(hWts, "WTSEnumerateProcessesW")));
        auto pWtsFree = reinterpret_cast<FnWtsFree>(reinterpret_cast<void*>(GetProcAddress(hWts, "WTSFreeMemory")));
        auto takeCurrentSnapPids = []() -> std::unordered_set<uint32_t> {
            std::unordered_set<uint32_t> pids;
            HANDLE hs = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if (hs == INVALID_HANDLE_VALUE) return pids;
            PROCESSENTRY32W pe{};
            pe.dwSize = sizeof(pe);
            if (Process32FirstW(hs, &pe)) {
                do {
                    pids.insert(pe.th32ProcessID);
                } while (Process32NextW(hs, &pe));
            }
            CloseHandle(hs);
            return pids;
        };

        if (pWtsEnum && pWtsFree) {
            std::unordered_set<uint32_t> snapBefore = takeCurrentSnapPids();
            WTS_PROCESS_INFOW_LOCAL* wtsList = nullptr;
            DWORD wtsCount = 0;
            if (!snapBefore.empty() && pWtsEnum(nullptr, 0, 1, &wtsList, &wtsCount) && wtsList) {
                std::unordered_set<uint32_t> snapAfter = takeCurrentSnapPids();
                DWORD selfPid = GetCurrentProcessId();
                for (DWORD i = 0; i < wtsCount; ++i) {
                    DWORD pid = wtsList[i].ProcessId;
                    if (pid <= 4 || pid == selfPid || snapBefore.count(pid) > 0 || snapAfter.count(pid) > 0 ||
                        ancestorPids.count(pid) > 0) {
                        continue;
                    }
                    HANDLE hP = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
                    if (!hP) continue;
                    DWORD exitCode = 0;
                    wchar_t pathBuf[MAX_PATH * 2]{};
                    DWORD pLen = MAX_PATH * 2;
                    bool alive = GetExitCodeProcess(hP, &exitCode) && exitCode == STILL_ACTIVE;
                    bool gotPath = QueryFullProcessImageNameW(hP, 0, pathBuf, &pLen) != FALSE;
                    CloseHandle(hP);
                    if (!alive || !gotPath || IsOwnExecutableFile(pathBuf) || IsVerifiedSystemBinary(pathBuf)) {
                        continue;
                    }
                    TrustStatus tr = VerifyFileTrust(pathBuf);
                    if (tr == TrustStatus::TRUSTED_MICROSOFT || tr == TrustStatus::TRUSTED_THIRD_PARTY) {
                        continue;
                    }
                    Finding f;
                    f.category = Category::PE_HEURISTIC;
                    f.severity = Severity::CRITICAL;
                    f.family = "Rootkit.HiddenProcess_CrossView";
                    f.target = WideToUtf8(pathBuf) + " (PID " + std::to_string(pid) + ")";
                    f.reason = "Обнаружен скрытый неподписанный процесс (отсутствует в Toolhelp32, найден через WTSEnumerateProcessesW)";
                    f.pid = pid;
                    f.file_path = pathBuf;
                    findings.push_back(std::move(f));
                }
                pWtsFree(wtsList);
            }
        }
        FreeLibrary(hWts);
    }

    return findings;
}

void MemoryAndProcessScanner::InspectSingleProcess(
    const ProcessRecord& proc,
    const std::unordered_set<uint32_t>& ancestor_pids,
    const std::unordered_set<uint32_t>& topmost_fullscreen_pids,
    const std::filesystem::path& dump_dir,
    std::vector<Finding>& out,
    bool scan_memory) {

    std::wstring nameLow = ToLowerW(proc.name);
    std::wstring cmdLow = ToLowerW(proc.cmdline);

    if (cmdLow.find(L"--mock-implant") == std::wstring::npos) {
        if (ancestor_pids.count(proc.pid) > 0) {
            return;
        }
        if (nameLow == L"antirat.exe" || nameLow == L"antirat_gui.exe" || nameLow == L"antirat_ui.exe" ||
            nameLow == L"diec.exe" || nameLow == L"die.exe" || nameLow == L"yara64.exe") {
            return;
        }
        if ((nameLow == L"python.exe" || nameLow == L"pythonw.exe") &&
            (cmdLow.find(L"antirat_gui.py") != std::wstring::npos ||
             cmdLow.find(L"rat_static_inspector.py") != std::wstring::npos)) {
            return;
        }
    }

    std::string dispTarget = proc.full_path.empty() ? WideToUtf8(proc.name) : WideToUtf8(proc.full_path);
    dispTarget += " (PID " + std::to_string(proc.pid) + ")";

    if (!proc.desktop_info.empty()) {
        std::wstring dLow = ToLowerW(proc.desktop_info);
        if (dLow.rfind(L"winsta0\\", 0) == 0) {
            std::wstring subDesk = dLow.substr(8);
            bool clonedHvncBrowser = !proc.cmdline.empty() &&
                                     cmdLow.find(L"--allow-no-sandbox-job") != std::wstring::npos &&
                                     subDesk != L"default";
            if (IsKnownHvncDesktopName(subDesk) || clonedHvncBrowser) {
                Finding f;
                f.category = Category::HVNC_HIDDEN_DESKTOP;
                f.severity = Severity::CRITICAL;
                f.family = "RAT.HVNC.HiddenDesktopSession";
                f.target = dispTarget;
                f.reason = "Процесс запущен на скрытом рабочем столе HVNC (" + WideToUtf8(proc.desktop_info) + ")";
                f.pid = proc.pid;
                if (!IsVerifiedSystemBinary(proc.full_path)) f.file_path = proc.full_path;
                out.push_back(std::move(f));
            }
        }
    }

    PEAnalysis peInfo{};
    bool inDropDir = !proc.full_path.empty() && IsUserWritableSuspiciousPath(proc.full_path);
    if (!proc.full_path.empty()) {
        if (IsCoreWindowsProcessName(nameLow) || IsSacrificialRunPeHost(nameLow) || inDropDir) {
            peInfo = AnalyzePEFile(proc.full_path);
        } else {
            peInfo.trust = VerifyFileTrust(proc.full_path);
            if (peInfo.trust == TrustStatus::UNSIGNED || peInfo.trust == TrustStatus::INVALID_SIGNATURE) {
                peInfo = AnalyzePEFile(proc.full_path);
            }
        }
    }

    if (cmdLow.find(L"--mock-implant") == std::wstring::npos &&
        !proc.full_path.empty() && IsOwnExecutableFile(proc.full_path)) {
        return;
    }

    bool isTrustedSigned = (peInfo.trust == TrustStatus::TRUSTED_MICROSOFT ||
                            peInfo.trust == TrustStatus::TRUSTED_THIRD_PARTY);
    bool isUnsigned = (peInfo.trust == TrustStatus::UNSIGNED ||
                       peInfo.trust == TrustStatus::INVALID_SIGNATURE);

    if (IsCoreWindowsProcessName(nameLow) && !proc.full_path.empty()) {
        if (!IsLegitWindowsSystemPath(proc.full_path) || peInfo.trust != TrustStatus::TRUSTED_MICROSOFT) {
            Finding f;
            f.category = Category::RAT_BEHAVIOR_FUSION;
            f.severity = Severity::CRITICAL;
            f.family = "RAT.SystemProcessMasquerade";
            f.target = dispTarget;
            f.reason = "Маскировка под системный процесс Windows (" + WideToUtf8(proc.name) + " без подписи Microsoft)";
            f.pid = proc.pid;
            f.file_path = proc.full_path;
            out.push_back(std::move(f));
        }
    }

    if (!proc.cmdline.empty()) {
        std::string cmdUtf8 = WideToUtf8(proc.cmdline);
        static const std::vector<std::tuple<std::regex, std::string, Severity>> cmdRules = {
            {std::regex(XOR_A(R"((\s--uac-off\b|\belevated-steal\b|\\Microsoft\\Windows\\Explorer\\[^\\]+\.exe.*--installed))"), std::regex::icase),
             "Windows.RAT.WebRAT_v2", Severity::CRITICAL},
            {std::regex(XOR_A(R"((catcrypt_show\.vbs|\$unlocker_id\.ux-cryptobytes|svchosts\.exe\s+--guard))"), std::regex::icase),
             "Windows.Trojan.Winlocker", Severity::CRITICAL},
            {std::regex(R"(netsh(\.exe)?\s+advfirewall\s+firewall\s+add\s+rule\s+.*WinBlock_)", std::regex::icase),
             "RAT.AVFirewallBlocker", Severity::CRITICAL},
            {std::regex(R"((chrome|msedge|brave)\.exe.*--no-sandbox.*--allow-no-sandbox-job.*--disable-gpu)", std::regex::icase),
             "RAT.HVNC.ClonedBrowserSession", Severity::CRITICAL},
            {std::regex(R"(powershell(\.exe)?\s+.*(-w\s+hidden|-windowstyle\s+hidden).*(downloadstring|frombase64string|iex\s*\())", std::regex::icase),
             "RAT.Stager.HiddenPowerShellDropper", Severity::CRITICAL},
            {std::regex(R"((mshta|regsvr32)(\.exe)?\s+.*(http://|https://))", std::regex::icase),
             "RAT.Stager.RemoteScriptLoader", Severity::CRITICAL},
            {std::regex(R"(tasklist\s+/fi\s+\"pid eq .*find\s+/i\s+.*errorlevel\s+1.*start)", std::regex::icase),
             "Windows.RAT.Bat_sRAT_Watchdog", Severity::CRITICAL}
        };
        for (const auto& [rx, fam, sev] : cmdRules) {
            if (std::regex_search(cmdUtf8, rx)) {
                Finding f;
                f.category = Category::RAT_BEHAVIOR_FUSION;
                f.severity = sev;
                f.family = fam;
                f.target = dispTarget;
                f.reason = "Вредоносная команда запуска RAT: " + cmdUtf8.substr(0, 140);
                f.pid = proc.pid;
                if (!IsVerifiedSystemBinary(proc.full_path)) f.file_path = proc.full_path;
                out.push_back(std::move(f));
                break;
            }
        }
    }

    if (!proc.full_path.empty() && peInfo.is_valid_pe && isUnsigned) {
        bool isFullscreenTopmost = (topmost_fullscreen_pids.count(proc.pid) > 0);
        if ((isFullscreenTopmost && (peInfo.has_winlocker_imports || peInfo.has_critical_proc_import || inDropDir)) ||
            (inDropDir && peInfo.has_winlocker_imports)) {
            Finding f;
            f.category = Category::WINLOCKER_THREAT;
            f.severity = Severity::CRITICAL;
            f.family = isFullscreenTopmost ? "Winlocker.ActiveScreenLock" : "Winlocker.BehavioralIAT";
            f.target = dispTarget;
            f.reason = isFullscreenTopmost
                ? "Неподписанный процесс удерживает полноэкранное окно WS_EX_TOPMOST поверх системы с признаками блокировки ввода"
                : "Неподписанный процесс в пользовательской папке импортирует API блокировки ввода/экрана";
            f.pid = proc.pid;
            f.file_path = proc.full_path;
            out.push_back(std::move(f));
        }

        if (peInfo.has_koivm_section || peInfo.has_critical_proc_import ||
            ((inDropDir || IsLegitWindowsSystemPath(proc.full_path)) && peInfo.has_injector_imports && peInfo.has_rat_spy_imports)) {
            std::string reason = peInfo.has_koivm_section
                ? "Виртуализированная сборка .NET (секция KoiVM / Beds-Protector)"
                : (peInfo.has_critical_proc_import
                   ? "Неподписанный процесс импортирует критический системный флаг (BSOD-защита RAT)"
                   : "Сочетание API инжекта процессов (RunPE) и скрытого наблюдения (HVNC/кейлоггер/камера)");
            Finding f;
            f.category = Category::PE_HEURISTIC;
            f.severity = Severity::CRITICAL;
            f.family = "RAT.ProtectedOrInjectorImplant";
            f.target = dispTarget;
            f.reason = reason;
            f.pid = proc.pid;
            f.file_path = proc.full_path;
            out.push_back(std::move(f));
        }

        if (peInfo.core_pe_size <= 28ULL * 1024 * 1024) {
            if (auto stHit = StructuralRatDetector::AnalyzeFile(proc.full_path); stHit.matched) {
                Finding f;
                f.category = (stHit.family == "Windows.Trojan.Winlocker")
                    ? Category::WINLOCKER_THREAT
                    : Category::STRUCTURAL_INVARIANT;
                f.severity = Severity::CRITICAL;
                f.family = stHit.family;
                f.target = dispTarget;
                f.reason = stHit.detail;
                f.pid = proc.pid;
                f.file_path = proc.full_path;
                out.push_back(std::move(f));
            }

            auto diskHits = yara_.ScanFile(proc.full_path, 24);
            for (const auto& yh : diskHits) {
                Finding f;
                f.category = Category::YARA_MATCH;
                f.severity = yh.severity;
                f.family = yh.threat_name;
                f.target = dispTarget;
                f.reason = "Совпадение с сигнатурой RAT (" + yh.rule_name + ")";
                f.pid = proc.pid;
                f.file_path = proc.full_path;
                out.push_back(std::move(f));
            }
        }
    }

    HANDLE hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, proc.pid);
    if (!hProc) return;

    if (isUnsigned && !isTrustedSigned && !IsVerifiedSystemBinary(proc.full_path)) {
        if (QueryProcessIsCriticalBSOD(hProc)) {
            Finding f;
            f.category = Category::CRITICAL_PROC_BSOD;
            f.severity = Severity::CRITICAL;
            f.family = "RAT.CriticalProcess_BSOD_Guard";
            f.target = dispTarget;
            f.reason = "Неподписанный процесс установил ядерную BSOD-защиту от завершения";
            f.pid = proc.pid;
            f.file_path = proc.full_path;
            out.push_back(std::move(f));
        }
    }

    static const size_t amsiOff64 = GetLocalExportOffset(L"amsi.dll", "AmsiScanBuffer");
    static const size_t etwOff64  = GetLocalExportOffset(L"ntdll.dll", "EtwEventWrite");
    static const size_t amsiOff32 = GetDiskExportOffset(L"C:\\Windows\\SysWOW64\\amsi.dll", "AmsiScanBuffer");
    static const size_t etwOff32  = GetDiskExportOffset(L"C:\\Windows\\SysWOW64\\ntdll.dll", "EtwEventWrite");
    bool isSacrificial = IsSacrificialRunPeHost(nameLow);
    bool shouldCheckModules = (isUnsigned || isSacrificial);

    HMODULE mods[512];
    DWORD cbNeeded = 0;
    if (shouldCheckModules && EnumProcessModulesEx(hProc, mods, sizeof(mods), &cbNeeded, LIST_MODULES_ALL)) {
        DWORD modCount = std::min<DWORD>(cbNeeded / sizeof(HMODULE), 512);
        bool hasClrLoaded = false;
        bool amsiPatched = false;
        bool etwPatched = false;

        for (DWORD m = 0; m < modCount; ++m) {
            wchar_t modName[MAX_PATH]{};
            if (!GetModuleBaseNameW(hProc, mods[m], modName, MAX_PATH)) continue;
            std::wstring mLow = ToLowerW(modName);

            if (mLow == L"clr.dll" || mLow == L"coreclr.dll" || mLow == L"mscoreei.dll") {
                hasClrLoaded = true;
            } else if (mLow == L"amsi.dll" || mLow == L"ntdll.dll") {
                wchar_t modFull[MAX_PATH * 2]{};
                GetModuleFileNameExW(hProc, mods[m], modFull, MAX_PATH * 2);
                bool isWowMod = (ToLowerW(modFull).find(L"\\syswow64\\") != std::wstring::npos);
                if (mLow == L"amsi.dll") {
                    size_t off = isWowMod ? amsiOff32 : amsiOff64;
                    if (off != 0) {
                        uint8_t prologue[16]{};
                        SIZE_T got = 0;
                        const uint8_t* remoteFn = reinterpret_cast<const uint8_t*>(mods[m]) + off;
                        if (ReadProcessMemory(hProc, remoteFn, prologue, sizeof(prologue), &got) &&
                            IsAmsiProloguePatched(prologue, got)) {
                            amsiPatched = true;
                        }
                    }
                } else {
                    size_t off = isWowMod ? etwOff32 : etwOff64;
                    if (off != 0) {
                        uint8_t prologue[16]{};
                        SIZE_T got = 0;
                        const uint8_t* remoteFn = reinterpret_cast<const uint8_t*>(mods[m]) + off;
                        if (ReadProcessMemory(hProc, remoteFn, prologue, sizeof(prologue), &got) &&
                            IsEtwEventWritePatched(prologue, got)) {
                            etwPatched = true;
                        }
                    }
                }
            }
        }

        bool canFlagStandaloneEtw = (isSacrificial || (isUnsigned && !isTrustedSigned && !IsStandardJitHostProcess(nameLow)));
        if (amsiPatched || (etwPatched && canFlagStandaloneEtw)) {
            Finding f;
            f.category = Category::AMSI_ETW_BYPASS;
            f.severity = Severity::CRITICAL;
            f.family = (amsiPatched && etwPatched) ? "RAT.DualBypass_AMSI_ETW" : "RAT.InMemory_AMSI_ETW_Bypass";
            f.target = dispTarget;
            f.reason = (amsiPatched && etwPatched)
                ? "В памяти процесса одновременно пропатчены AmsiScanBuffer и системная телеметрия EtwEventWrite"
                : "В памяти процесса пропатчен антивирусный интерфейс AmsiScanBuffer / EtwEventWrite";
            f.pid = proc.pid;
            if (!IsVerifiedSystemBinary(proc.full_path)) f.file_path = proc.full_path;
            out.push_back(std::move(f));
        }

        if (hasClrLoaded && peInfo.is_valid_pe && !peInfo.is_dotnet && isSacrificial) {
            Finding f;
            f.category = Category::MEMORY_INJECTION;
            f.severity = Severity::CRITICAL;
            f.family = "RAT.RunPE_CLR_Hollowing";
            f.target = dispTarget;
            f.reason = "Системная утилита Windows используется как контейнер для инжекта .NET RAT в память (RunPE/Donut)";
            f.pid = proc.pid;
            out.push_back(std::move(f));
        }
    }

    if (!scan_memory || IsStandardJitHostProcess(nameLow)) {
        CloseHandle(hProc);
        return;
    }

    MEMORY_BASIC_INFORMATION mbi{};
    uint8_t* addr = nullptr;
    size_t totalExecScanned = 0;
    size_t totalRwScanned = 0;
    size_t totalImageScanned = 0;
    const size_t maxExecScanBytes = 32 * 1024 * 1024;
    const size_t maxRwScanBytes   = 32 * 1024 * 1024;
    const size_t maxImageScanBytes = 24 * 1024 * 1024;

    bool reportedReflectivePE = false;
    bool reportedEmbeddedC2 = false;
    bool reportedStructuralMem = false;
    std::set<std::string> reportedYaraRules;

    while (VirtualQueryEx(hProc, addr, &mbi, sizeof(mbi)) == sizeof(mbi)) {
        uint8_t* nextAddr = static_cast<uint8_t*>(mbi.BaseAddress) + mbi.RegionSize;
        if (nextAddr <= addr) break;
        addr = nextAddr;

        if (mbi.State != MEM_COMMIT) continue;
        if ((mbi.Protect & PAGE_GUARD) || (mbi.Protect & PAGE_NOACCESS)) continue;

        bool isExec = (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
        bool isPriv = (mbi.Type == MEM_PRIVATE);
        bool isImgOrMap = (mbi.Type == MEM_IMAGE || mbi.Type == MEM_MAPPED);

        std::wstring exeLow = ToLowerW(std::filesystem::path(proc.full_path).filename().wstring());
        bool isLolBinHost = (exeLow == L"powershell.exe" || exeLow == L"pwsh.exe" ||
                             exeLow == L"msbuild.exe" || exeLow == L"regasm.exe" ||
                             exeLow == L"installutil.exe" || exeLow == L"regsvcs.exe" ||
                             exeLow == L"cvtres.exe" || exeLow == L"mshta.exe" ||
                             exeLow == L"wscript.exe" || exeLow == L"cscript.exe");
        size_t rwLimit = (isUnsigned || !isTrustedSigned) ? maxRwScanBytes : (8ULL * 1024 * 1024);

        bool needImageScan = (isSacrificial || !peInfo.is_valid_pe || !std::filesystem::exists(proc.full_path));
        bool inspectExec = (isPriv && isExec && totalExecScanned < maxExecScanBytes);
        bool inspectRw   = (isPriv && !isExec && (isUnsigned || isSacrificial || isLolBinHost) &&
                            mbi.RegionSize <= 32 * 1024 * 1024 && totalRwScanned < rwLimit);
        bool inspectImg  = (isImgOrMap && isUnsigned && !isTrustedSigned && needImageScan &&
                            !IsVerifiedSystemBinary(proc.full_path) && totalImageScanned < maxImageScanBytes);

        if ((!inspectExec && !inspectRw && !inspectImg) || mbi.RegionSize > 32 * 1024 * 1024) continue;

        if (inspectImg && !inspectExec && !inspectRw) {
            wchar_t mapBuf[MAX_PATH * 2]{};
            DWORD mapLen = GetMappedFileNameW(hProc, mbi.BaseAddress, mapBuf, MAX_PATH * 2);
            if (mapLen > 0) {
                std::wstring mapLow = ToLowerW(std::wstring(mapBuf, mapLen));
                if (mapLow.find(L"\\windows\\system32\\") != std::wstring::npos ||
                    mapLow.find(L"\\windows\\syswow64\\") != std::wstring::npos ||
                    mapLow.find(L"\\windows\\winsxs\\") != std::wstring::npos ||
                    mapLow.find(L"\\windows\\assembly\\") != std::wstring::npos ||
                    mapLow.find(L"\\windows\\microsoft.net\\") != std::wstring::npos ||
                    mapLow.find(L"\\windows\\globalization\\") != std::wstring::npos ||
                    mapLow.find(L"\\windows\\fonts\\") != std::wstring::npos) {
                    continue;
                }
            }
        }

        std::vector<uint8_t> memBuf(mbi.RegionSize);
        SIZE_T got = 0;
        if (!ReadProcessMemory(hProc, mbi.BaseAddress, memBuf.data(), mbi.RegionSize, &got) || got < 64) {
            continue;
        }
        if (isPriv && isExec) totalExecScanned += got;
        else if (isPriv) totalRwScanned += got;
        else totalImageScanned += got;

        if (!reportedReflectivePE && isPriv && isExec && HasValidInMemoryPEHeader(memBuf.data(), got)) {
            reportedReflectivePE = true;
            std::wstring dumped = DumpMemoryRegionToDisk(dump_dir, proc.pid, mbi.BaseAddress, memBuf.data(), got);
            Finding f;
            f.category = Category::MEMORY_INJECTION;
            f.severity = Severity::CRITICAL;
            f.family = "RAT.ReflectivePE_InMemory";
            f.target = dispTarget;
            f.reason = "Исполняемый PE-модуль загружен напрямую в приватную память в обход загрузчика Windows";
            f.pid = proc.pid;
            f.dumped_mem_path = dumped;
            if (!IsVerifiedSystemBinary(proc.full_path)) f.file_path = proc.full_path;
            out.push_back(std::move(f));
        }

        if (!reportedStructuralMem && (isExec || isUnsigned || isSacrificial || isLolBinHost)) {
            if (auto stHit = StructuralRatDetector::AnalyzeBuffer(memBuf.data(), got, true); stHit.matched) {
                reportedStructuralMem = true;
                std::wstring dumped = DumpMemoryRegionToDisk(dump_dir, proc.pid, mbi.BaseAddress, memBuf.data(), got);
                Finding f;
                bool isWl = (stHit.family == "Windows.Trojan.Winlocker");
                f.category = isWl ? Category::WINLOCKER_THREAT : Category::STRUCTURAL_INVARIANT;
                f.severity = Severity::CRITICAL;
                f.family = stHit.family;
                f.target = dispTarget;
                f.reason = isWl
                    ? ("В памяти процесса обнаружен блокировщик экрана: " + stHit.detail)
                    : ("В памяти процесса обнаружен криптографический/структурный маркер RAT: " + stHit.detail);
                f.pid = proc.pid;
                f.dumped_mem_path = dumped;
                if (!IsVerifiedSystemBinary(proc.full_path)) f.file_path = proc.full_path;
                out.push_back(std::move(f));
            }
        }

        if (!reportedEmbeddedC2 && isUnsigned && !isTrustedSigned) {
            std::string c2Hit = ScanBufferForRatC2Endpoint(memBuf.data(), got);
            if (!c2Hit.empty()) {
                reportedEmbeddedC2 = true;
                Finding f;
                f.category = Category::NETWORK_C2;
                f.severity = Severity::CRITICAL;
                f.family = "RAT.VerifiedCloudC2";
                f.target = dispTarget;
                f.reason = "Обнаружен активный адрес C2 в ОЗУ процесса: " + c2Hit;
                f.pid = proc.pid;
                f.file_path = proc.full_path;
                out.push_back(std::move(f));
            }
        }

        auto yaraHits = yara_.ScanBuffer(memBuf.data(), got, true);
        for (const auto& yh : yaraHits) {
            if (reportedYaraRules.insert(yh.rule_name).second) {
                std::wstring dumped = DumpMemoryRegionToDisk(dump_dir, proc.pid, mbi.BaseAddress, memBuf.data(), got);
                Finding f;
                f.category = Category::YARA_MATCH;
                f.severity = yh.severity;
                f.family = yh.threat_name;
                f.target = dispTarget;
                f.reason = "В ОЗУ процесса обнаружен код RAT (" + yh.rule_name + ")";
                f.pid = proc.pid;
                f.dumped_mem_path = dumped;
                if (!IsVerifiedSystemBinary(proc.full_path)) f.file_path = proc.full_path;
                out.push_back(std::move(f));
            }
        }
    }

    CloseHandle(hProc);
}

}
