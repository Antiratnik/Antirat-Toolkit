#include "bootkit_scanner.hpp"
#include "pe_trust.hpp"
#include <winioctl.h>
#include <psapi.h>
#include <bcrypt.h>
#include <aclapi.h>
#include <wincrypt.h>
#include <mscat.h>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <regex>
#include <set>
#include <sstream>

namespace antirat {

namespace {

static const GUID kEspPartitionGuid = {
    0xC12A7328, 0xF81F, 0x11D2, {0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B}
};

std::wstring GetSystem32File(const wchar_t* name) {
    wchar_t sys[MAX_PATH]{};
    UINT n = GetSystemDirectoryW(sys, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return {};
    return (std::filesystem::path(sys) / name).wstring();
}

std::wstring FindEspVolumeRoot() {
    wchar_t vol[MAX_PATH * 2]{};
    HANDLE hFind = FindFirstVolumeW(vol, MAX_PATH * 2);
    if (hFind == INVALID_HANDLE_VALUE) return {};

    std::wstring found;
    do {
        std::wstring v(vol);
        std::wstring devPath = v;
        if (!devPath.empty() && devPath.back() == L'\\') devPath.pop_back();
        HANDLE hVol = CreateFileW(devPath.c_str(), GENERIC_READ,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                  OPEN_EXISTING, 0, nullptr);
        if (hVol != INVALID_HANDLE_VALUE) {
            PARTITION_INFORMATION_EX pix{};
            DWORD ret = 0;
            if (DeviceIoControl(hVol, IOCTL_DISK_GET_PARTITION_INFO_EX, nullptr, 0,
                                &pix, sizeof(pix), &ret, nullptr)) {
                if (pix.PartitionStyle == PARTITION_STYLE_GPT &&
                    std::memcmp(&pix.Gpt.PartitionType, &kEspPartitionGuid, sizeof(GUID)) == 0) {
                    found = v;
                    CloseHandle(hVol);
                    break;
                }
            }
            CloseHandle(hVol);
        }
    } while (FindNextVolumeW(hFind, vol, MAX_PATH * 2));

    FindVolumeClose(hFind);
    return found;
}

std::string ComputeHmacSha256(const std::string& keyStr, const std::string& msg) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG) != 0) {
        return {};
    }
    DWORD objLen = 0, cb = 0;
    BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objLen), sizeof(objLen), &cb, 0);
    std::vector<uint8_t> hashObj(objLen);
    uint8_t digest[32]{};
    if (BCryptCreateHash(hAlg, &hHash, hashObj.data(), objLen,
                         reinterpret_cast<PUCHAR>(const_cast<char*>(keyStr.data())),
                         static_cast<ULONG>(keyStr.size()), 0) == 0) {
        BCryptHashData(hHash, reinterpret_cast<PUCHAR>(const_cast<char*>(msg.data())),
                       static_cast<ULONG>(msg.size()), 0);
        BCryptFinishHash(hHash, digest, 32, 0);
        BCryptDestroyHash(hHash);
    }
    BCryptCloseAlgorithmProvider(hAlg, 0);
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (uint8_t b : digest) oss << std::setw(2) << static_cast<int>(b);
    return oss.str();
}

std::string ReadMachineGuid() {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography", 0,
                      KEY_READ | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS) {
        return "ANTIRAT_FALLBACK_KEY";
    }
    wchar_t buf[128]{};
    DWORD sz = sizeof(buf) - sizeof(wchar_t), tp = 0;
    std::string res = "ANTIRAT_FALLBACK_KEY";
    if (RegQueryValueExW(hKey, L"MachineGuid", nullptr, &tp, reinterpret_cast<LPBYTE>(buf), &sz) == ERROR_SUCCESS &&
        tp == REG_SZ) {
        res = WideToUtf8(buf);
    }
    RegCloseKey(hKey);
    return res;
}

bool RunSystem32CmdCapture(const std::wstring& exePath, std::wstring args, std::string& outText, DWORD& exitCode, DWORD timeoutMs = 10000) {
    exitCode = 1;
    if (exePath.empty() || !std::filesystem::exists(exePath)) return false;

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE hRead = nullptr, hWrite = nullptr;
    if (!CreatePipe(&hRead, &hWrite, &sa, 0)) return false;
    SetHandleInformation(hRead, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = hWrite;
    si.hStdError = hWrite;
    PROCESS_INFORMATION pi{};
    std::wstring cmdline = L"\"" + exePath + L"\" " + args;
    BOOL ok = CreateProcessW(exePath.c_str(), cmdline.data(), nullptr, nullptr, TRUE,
                             CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(hWrite);
    if (!ok) {
        CloseHandle(hRead);
        return false;
    }

    char buf[4096]{};
    DWORD got = 0;
    while (ReadFile(hRead, buf, sizeof(buf), &got, nullptr) && got > 0) {
        outText.append(buf, got);
    }
    CloseHandle(hRead);
    WaitForSingleObject(pi.hProcess, timeoutMs);
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

void HardenDirectoryAdminOnly(const std::filesystem::path& dir) {
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    DWORD attrs = GetFileAttributesW(dir.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT)) return;

    PSID pAdminSid = nullptr;
    PSID pSystemSid = nullptr;
    SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
    if (!AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                  DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &pAdminSid)) {
        return;
    }
    if (!AllocateAndInitializeSid(&ntAuth, 1, SECURITY_LOCAL_SYSTEM_RID,
                                  0, 0, 0, 0, 0, 0, 0, &pSystemSid)) {
        FreeSid(pAdminSid);
        return;
    }
    EXPLICIT_ACCESSW ea[2]{};
    ea[0].grfAccessPermissions = GENERIC_ALL;
    ea[0].grfAccessMode = SET_ACCESS;
    ea[0].grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
    ea[0].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea[0].Trustee.ptstrName = static_cast<LPWSTR>(pAdminSid);

    ea[1].grfAccessPermissions = GENERIC_ALL;
    ea[1].grfAccessMode = SET_ACCESS;
    ea[1].grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
    ea[1].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea[1].Trustee.ptstrName = static_cast<LPWSTR>(pSystemSid);

    PACL pAcl = nullptr;
    if (SetEntriesInAclW(2, ea, nullptr, &pAcl) == ERROR_SUCCESS && pAcl) {
        std::wstring dStr = dir.wstring();
        SetNamedSecurityInfoW(dStr.data(), SE_FILE_OBJECT,
                              DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                              nullptr, nullptr, pAcl, nullptr);
        LocalFree(pAcl);
    }
    FreeSid(pAdminSid);
    FreeSid(pSystemSid);
}

bool EnableShutdownPrivilege() {
    HANDLE hTok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hTok)) return false;
    LUID luid{};
    bool ok = LookupPrivilegeValueW(nullptr, SE_SHUTDOWN_NAME, &luid) != FALSE;
    if (ok) {
        TOKEN_PRIVILEGES tp{};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        ok = AdjustTokenPrivileges(hTok, FALSE, &tp, sizeof(tp), nullptr, nullptr) != FALSE;
    }
    CloseHandle(hTok);
    return ok;
}

std::wstring NormalizeDriverImagePath(const std::wstring& raw) {
    if (raw.empty()) return {};
    std::wstring s = raw;
    std::wstring low = ToLowerW(s);
    if (low.rfind(L"\\systemroot\\", 0) == 0) {
        wchar_t winDir[MAX_PATH]{};
        UINT n = GetWindowsDirectoryW(winDir, MAX_PATH);
        if (n > 0 && n < MAX_PATH) {
            return std::wstring(winDir) + L"\\" + s.substr(12);
        }
    }
    if (low.rfind(L"system32\\", 0) == 0 || low.rfind(L"syswow64\\", 0) == 0) {
        wchar_t winDir[MAX_PATH]{};
        UINT n = GetWindowsDirectoryW(winDir, MAX_PATH);
        if (n > 0 && n < MAX_PATH) {
            return std::wstring(winDir) + L"\\" + s;
        }
    }
    if (low.rfind(L"\\??\\", 0) == 0) {
        return s.substr(4);
    }
    return ExpandEnvW(s);
}

std::filesystem::path FindVerifiedMicrosoftBootmgfw() {
    wchar_t winDir[MAX_PATH]{};
    if (GetWindowsDirectoryW(winDir, MAX_PATH) == 0) return {};
    std::filesystem::path primary = std::filesystem::path(winDir) / L"Boot" / L"EFI" / L"bootmgfw.efi";
    if (std::filesystem::exists(primary) && VerifyFileTrust(primary.wstring()) == TrustStatus::TRUSTED_MICROSOFT) {
        return primary;
    }
    std::filesystem::path winsxs = std::filesystem::path(winDir) / L"WinSxS";
    std::error_code ec;
    if (!std::filesystem::exists(winsxs, ec)) return {};
    int scanned = 0;
    for (const auto& entry : std::filesystem::directory_iterator(winsxs, ec)) {
        if (!entry.is_directory(ec)) continue;
        if (++scanned > 2000) break;
        std::wstring dname = ToLowerW(entry.path().filename().wstring());
        if (dname.find(L"bootmanager-efi") != std::wstring::npos || dname.find(L"boot-environment") != std::wstring::npos) {
            std::filesystem::path cand = entry.path() / L"bootmgfw.efi";
            if (std::filesystem::exists(cand, ec) && VerifyFileTrust(cand.wstring()) == TrustStatus::TRUSTED_MICROSOFT) {
                return cand;
            }
        }
    }
    return {};
}

bool IsSystemDriveBitLockerProtected() {
    std::wstring mbde = GetSystem32File(L"manage-bde.exe");
    if (mbde.empty() || !std::filesystem::exists(mbde)) return false;
    std::string out;
    DWORD rc = 1;
    if (!RunSystem32CmdCapture(mbde, L"-status C:", out, rc, 8000)) return false;
    std::string low = ToLowerA(out);
    return (low.find("protection on") != std::string::npos ||
            low.find("зашифрован") != std::string::npos);
}

bool IsSafeBatchToken(const std::wstring& s, bool isService) {
    if (s.empty() || s.size() > 260) return false;
    for (wchar_t c : s) {
        if (c == L'"' || c == L'\r' || c == L'\n' || c == L'&' || c == L'|' ||
            c == L'>' || c == L'<' || c == L'^' || c == L'%' || c == L'!') {
            return false;
        }
        if (isService && !((c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'z') ||
                           (c >= L'A' && c <= L'Z') || c == L'_' || c == L'-')) {
            return false;
        }
    }
    return true;
}

bool WriteProtectedFileNoSymlink(const std::filesystem::path& p, const std::string& content) {
    DWORD attr = GetFileAttributesW(p.c_str());
    if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_REPARSE_POINT)) return false;
    HANDLE h = CreateFileW(p.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD wr = 0;
    BOOL ok = content.empty() || (WriteFile(h, content.data(), static_cast<DWORD>(content.size()), &wr, nullptr) && wr == content.size());
    CloseHandle(h);
    return ok != FALSE;
}

bool EnablePrivilegeW(const wchar_t* privName) {
    HANDLE hTok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hTok)) return false;
    LUID luid{};
    bool ok = LookupPrivilegeValueW(nullptr, privName, &luid) != FALSE;
    if (ok) {
        TOKEN_PRIVILEGES tp{};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        ok = AdjustTokenPrivileges(hTok, FALSE, &tp, sizeof(tp), nullptr, nullptr) != FALSE &&
             GetLastError() == ERROR_SUCCESS;
    }
    CloseHandle(hTok);
    return ok;
}

std::string BytesToHexLower(const uint8_t* data, size_t len) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (size_t i = 0; i < len; ++i) oss << std::setw(2) << static_cast<int>(data[i]);
    return oss.str();
}

std::string ComputePeAuthenticodeSha256(const std::filesystem::path& filePath) {
    HANDLE hFile = CreateFileW(filePath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               nullptr, OPEN_EXISTING, 0, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return {};
    HCATADMIN hCat = nullptr;
    if (!CryptCATAdminAcquireContext2(&hCat, nullptr, BCRYPT_SHA256_ALGORITHM, nullptr, 0)) {
        CloseHandle(hFile);
        return {};
    }
    DWORD sz = 64;
    std::vector<BYTE> digest(sz);
    BOOL ok = CryptCATAdminCalcHashFromFileHandle2(hCat, hFile, &sz, digest.data(), 0);
    CryptCATAdminReleaseContext(hCat, 0);
    CloseHandle(hFile);
    if (!ok || sz == 0) return {};
    return BytesToHexLower(digest.data(), sz);
}

bool HasUefiCaEmbeddedSignature(const std::filesystem::path& efiPath, bool* outIsLegacyUefiPublisher = nullptr) {
    if (outIsLegacyUefiPublisher) *outIsLegacyUefiPublisher = false;
    std::ifstream in(efiPath, std::ios::binary | std::ios::ate);
    if (!in) return false;
    std::streamsize fsz = in.tellg();
    if (fsz < 512 || fsz > 16 * 1024 * 1024) return false;
    in.seekg(0, std::ios::beg);
    std::vector<uint8_t> buf(static_cast<size_t>(fsz));
    if (!in.read(reinterpret_cast<char*>(buf.data()), fsz)) return false;

    if (buf[0] != 'M' || buf[1] != 'Z') return false;
    uint32_t peOff = 0;
    std::memcpy(&peOff, buf.data() + 0x3C, 4);
    if (peOff + sizeof(IMAGE_NT_HEADERS64) > buf.size()) return false;
    if (std::memcmp(buf.data() + peOff, "PE\0\0", 4) != 0) return false;

    auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(buf.data() + peOff);
    if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return false;
    const auto& secDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY];
    if (secDir.VirtualAddress == 0 || secDir.Size < 128) return false;
    if (static_cast<uint64_t>(secDir.VirtualAddress) + secDir.Size > buf.size()) return false;

    std::string certBlob(reinterpret_cast<const char*>(buf.data() + secDir.VirtualAddress), secDir.Size);
    if (outIsLegacyUefiPublisher) {
        bool has3rdPartyPublisher = (certBlob.find("Microsoft Windows UEFI Driver Publisher") != std::string::npos);
        bool hasProdPca = (certBlob.find("Microsoft Windows Production PCA") != std::string::npos);
        if (has3rdPartyPublisher && !hasProdPca && fsz < 512 * 1024) {
            *outIsLegacyUefiPublisher = true;
        }
    }
    for (const char* signer : {"Microsoft Corporation UEFI CA", "Canonical", "Debian", "Fedora", "Red Hat"}) {
        if (certBlob.find(signer) != std::string::npos) return true;
    }
    return false;
}

bool IsAlrmEncryptedContainer(const std::filesystem::path& p) {
    std::ifstream in(p, std::ios::binary);
    if (!in) return false;
    uint8_t hdr[16]{};
    if (!in.read(reinterpret_cast<char*>(hdr), sizeof(hdr))) return false;
    if (std::memcmp(hdr, "ALRM", 4) != 0) return false;
    uint32_t hdrSz = 0;
    std::memcpy(&hdrSz, hdr + 8, 4);
    return hdrSz == 512;
}

bool HasByovdInternalMarkers(const std::filesystem::path& sysPath, std::string& matchedMarker) {
    std::ifstream in(sysPath, std::ios::binary | std::ios::ate);
    if (!in) return false;
    std::streamsize fsz = in.tellg();
    if (fsz < 512 || fsz > 4 * 1024 * 1024) return false;
    in.seekg(0, std::ios::beg);
    std::string raw(static_cast<size_t>(fsz), '\0');
    if (!in.read(raw.data(), fsz)) return false;

    std::string low = ToLowerA(raw);
    static const char* kMarkers[] = {
        "rtcore64", "rtcore32", "dbutil_2_3", "dbutildrv2", "iqvw64e",
        "enetechnology", "eneio64", "winring0", "aswarpot", "asrdrv106",
        "gdrv.pdb", "zam64.pdb", "zamguard"
    };
    for (const char* mk : kMarkers) {
        if (low.find(mk) != std::string::npos) {
            matchedMarker = mk;
            return true;
        }
        std::string wpat;
        wpat.reserve(std::strlen(mk) * 2);
        for (const char* p = mk; *p; ++p) {
            wpat.push_back(*p);
            wpat.push_back('\0');
        }
        if (raw.find(wpat) != std::string::npos) {
            matchedMarker = mk;
            return true;
        }
    }
    return false;
}

static constexpr const wchar_t* kEfiGlobalGuid = L"{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}";
static constexpr const wchar_t* kEfiImageSecurityDbGuid = L"{D719B2CB-3D3A-4596-A3BC-DAD00E67656F}";
static constexpr uint16_t kRescueBootSlot = 0x007E;

bool ReadUefiDbxHasProdPca2011(bool& outReadSucceeded) {
    outReadSucceeded = false;
    if (!EnablePrivilegeW(L"SeSystemEnvironmentPrivilege")) return false;

    DWORD bufSize = 128 * 1024;
    std::vector<uint8_t> buf;
    DWORD len = 0;
    while (bufSize <= 2 * 1024 * 1024) {
        buf.assign(bufSize, 0);
        SetLastError(ERROR_SUCCESS);
        len = GetFirmwareEnvironmentVariableW(L"dbx", kEfiImageSecurityDbGuid, buf.data(), bufSize);
        if (len > 0) break;
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER) return false;
        bufSize *= 2;
    }
    if (len < 64 || len > buf.size()) return false;

    outReadSucceeded = true;
    std::string asciiView(reinterpret_cast<const char*>(buf.data()), len);
    std::string low = ToLowerA(asciiView);
    return low.find("windows production pca 2011") != std::string::npos;
}

bool GetPeFileVersion64(const std::filesystem::path& filePath, uint64_t& outVer) {
    outVer = 0;
    HMODULE hVer = LoadLibraryExW(L"version.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!hVer) return false;

    using FnGetVerSz = DWORD(WINAPI*)(LPCWSTR, LPDWORD);
    using FnGetVerInfo = BOOL(WINAPI*)(LPCWSTR, DWORD, DWORD, LPVOID);
    using FnVerQuery = BOOL(WINAPI*)(LPCVOID, LPCWSTR, LPVOID*, PUINT);
    auto pSz = reinterpret_cast<FnGetVerSz>(reinterpret_cast<void*>(GetProcAddress(hVer, "GetFileVersionInfoSizeW")));
    auto pInfo = reinterpret_cast<FnGetVerInfo>(reinterpret_cast<void*>(GetProcAddress(hVer, "GetFileVersionInfoW")));
    auto pQuery = reinterpret_cast<FnVerQuery>(reinterpret_cast<void*>(GetProcAddress(hVer, "VerQueryValueW")));

    bool ok = false;
    if (pSz && pInfo && pQuery) {
        DWORD dummy = 0;
        std::wstring wpath = filePath.wstring();
        DWORD sz = pSz(wpath.c_str(), &dummy);
        if (sz > 0 && sz <= 1024 * 1024) {
            std::vector<uint8_t> data(sz);
            if (pInfo(wpath.c_str(), 0, sz, data.data())) {
                VS_FIXEDFILEINFO* ffi = nullptr;
                UINT flen = 0;
                if (pQuery(data.data(), L"\\", reinterpret_cast<LPVOID*>(&ffi), &flen) && ffi && flen >= sizeof(VS_FIXEDFILEINFO)) {
                    outVer = (static_cast<uint64_t>(ffi->dwFileVersionMS) << 32) | ffi->dwFileVersionLS;
                    ok = (outVer != 0);
                }
            }
        }
    }
    FreeLibrary(hVer);
    return ok;
}

void ClearUefiRescueBootOption() {
    if (!EnablePrivilegeW(L"SeSystemEnvironmentPrivilege")) return;
    wchar_t slotName[16]{};
    wsprintfW(slotName, L"Boot%04X", kRescueBootSlot);
    SetFirmwareEnvironmentVariableW(slotName, kEfiGlobalGuid, nullptr, 0);
    uint16_t curNext = 0;
    if (GetFirmwareEnvironmentVariableW(L"BootNext", kEfiGlobalGuid, &curNext, sizeof(curNext)) == sizeof(curNext) &&
        curNext == kRescueBootSlot) {
        SetFirmwareEnvironmentVariableW(L"BootNext", kEfiGlobalGuid, nullptr, 0);
    }
}

std::filesystem::path FindVerifiedBootSdi() {
    wchar_t winDir[MAX_PATH]{};
    if (GetWindowsDirectoryW(winDir, MAX_PATH) == 0) return {};
    std::filesystem::path cands[] = {
        std::filesystem::path(winDir) / L"Boot" / L"DVD" / L"EFI" / L"boot.sdi",
        std::filesystem::path(winDir) / L"Boot" / L"DVD" / L"PCAT" / L"boot.sdi",
        std::filesystem::path(winDir) / L"System32" / L"Recovery" / L"boot.sdi"
    };
    for (const auto& p : cands) {
        std::error_code ec;
        if (!std::filesystem::exists(p, ec) || std::filesystem::file_size(p, ec) < 512 * 1024) continue;
        std::ifstream in(p, std::ios::binary);
        char mag[4]{};
        if (in.read(mag, 4) && std::memcmp(mag, "$SDI", 4) == 0) {
            return p;
        }
    }
    return {};
}

bool PrepareUefiBootNextRescue(const std::wstring& espRoot,
                               const std::filesystem::path& winBootMgfw,
                               const std::filesystem::path& bootSdiSrc,
                               std::vector<std::string>& outLogs) {
    if (espRoot.empty() || winBootMgfw.empty() || bootSdiSrc.empty()) return false;
    if (!EnablePrivilegeW(L"SeSystemEnvironmentPrivilege")) return false;

    std::wstring devPath = espRoot;
    if (!devPath.empty() && devPath.back() == L'\\') devPath.pop_back();
    HANDLE hVol = CreateFileW(devPath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_EXISTING, 0, nullptr);
    if (hVol == INVALID_HANDLE_VALUE) return false;

    PARTITION_INFORMATION_EX pix{};
    DISK_GEOMETRY_EX geom{};
    DWORD ret1 = 0, ret2 = 0;
    BOOL okPart = DeviceIoControl(hVol, IOCTL_DISK_GET_PARTITION_INFO_EX, nullptr, 0, &pix, sizeof(pix), &ret1, nullptr);
    BOOL okGeom = DeviceIoControl(hVol, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, nullptr, 0, &geom, sizeof(geom), &ret2, nullptr);
    CloseHandle(hVol);

    if (!okPart || pix.PartitionStyle != PARTITION_STYLE_GPT) return false;
    uint32_t sectorSize = (okGeom && geom.Geometry.BytesPerSector >= 512) ? geom.Geometry.BytesPerSector : 512u;

    std::filesystem::path repairDir = L"C:\\ProgramData\\AntiRAT\\BootRepair";
    std::filesystem::path sdiCopy = repairDir / L"boot.sdi";
    if (!CopyFileExW(bootSdiSrc.c_str(), sdiCopy.c_str(), nullptr, nullptr, nullptr, 0)) {
        return false;
    }

    std::filesystem::path rescueEspDir = std::filesystem::path(espRoot) / L"EFI" / L"AntiRAT_Rescue";
    std::error_code ec;
    std::filesystem::create_directories(rescueEspDir, ec);
    std::filesystem::path rescueBootMgfw = rescueEspDir / L"bootmgfw.efi";
    std::filesystem::path rescueBcd = rescueEspDir / L"BCD";
    std::filesystem::remove(rescueBcd, ec);

    if (!CopyFileExW(winBootMgfw.c_str(), rescueBootMgfw.c_str(), nullptr, nullptr, nullptr, 0)) {
        return false;
    }

    std::wstring bcdedit = GetSystem32File(L"bcdedit.exe");
    if (bcdedit.empty() || !std::filesystem::exists(bcdedit)) return false;

    std::wstring bcdW = rescueBcd.wstring();
    std::string outTxt;
    DWORD rc = 1;
    if (!RunSystem32CmdCapture(bcdedit, L"/createstore \"" + bcdW + L"\"", outTxt, rc, 8000) || rc != 0) {
        return false;
    }
    RunSystem32CmdCapture(bcdedit, L"/store \"" + bcdW + L"\" /create {bootmgr} /d \"AntiRAT UEFI Rescue\"", outTxt, rc, 8000);
    RunSystem32CmdCapture(bcdedit, L"/store \"" + bcdW + L"\" /create {ramdiskoptions}", outTxt, rc, 8000);
    RunSystem32CmdCapture(bcdedit, L"/store \"" + bcdW + L"\" /set {ramdiskoptions} ramdisksdidevice partition=C:", outTxt, rc, 8000);
    RunSystem32CmdCapture(bcdedit, L"/store \"" + bcdW + L"\" /set {ramdiskoptions} ramdisksdipath \\ProgramData\\AntiRAT\\BootRepair\\boot.sdi", outTxt, rc, 8000);

    std::string cOut;
    if (!RunSystem32CmdCapture(bcdedit, L"/store \"" + bcdW + L"\" /create /d \"AntiRAT WinRE Repair\" /application osloader", cOut, rc, 8000) || rc != 0) {
        return false;
    }
    std::smatch gm;
    std::regex grx(R"((\{[0-9a-fA-F-]{32,40}\}))");
    if (!std::regex_search(cOut, gm, grx) || gm.size() < 2) return false;

    std::wstring newGuid = Utf8ToWide(gm[1].str());
    std::wstring devSpec = L"ramdisk=[C:]\\ProgramData\\AntiRAT\\BootRepair\\antirat_winre.wim,{ramdiskoptions}";
    RunSystem32CmdCapture(bcdedit, L"/store \"" + bcdW + L"\" /set " + newGuid + L" device " + devSpec, outTxt, rc, 8000);
    RunSystem32CmdCapture(bcdedit, L"/store \"" + bcdW + L"\" /set " + newGuid + L" osdevice " + devSpec, outTxt, rc, 8000);
    RunSystem32CmdCapture(bcdedit, L"/store \"" + bcdW + L"\" /set " + newGuid + L" path \\windows\\system32\\winload.efi", outTxt, rc, 8000);
    RunSystem32CmdCapture(bcdedit, L"/store \"" + bcdW + L"\" /set " + newGuid + L" systemroot \\windows", outTxt, rc, 8000);
    RunSystem32CmdCapture(bcdedit, L"/store \"" + bcdW + L"\" /set " + newGuid + L" winpe yes", outTxt, rc, 8000);
    RunSystem32CmdCapture(bcdedit, L"/store \"" + bcdW + L"\" /set " + newGuid + L" detecthal yes", outTxt, rc, 8000);
    RunSystem32CmdCapture(bcdedit, L"/store \"" + bcdW + L"\" /displayorder " + newGuid, outTxt, rc, 8000);
    RunSystem32CmdCapture(bcdedit, L"/store \"" + bcdW + L"\" /default " + newGuid, outTxt, rc, 8000);
    RunSystem32CmdCapture(bcdedit, L"/store \"" + bcdW + L"\" /set {bootmgr} timeout 0", outTxt, rc, 8000);

#pragma pack(push, 1)
    struct EfiHardDriveDp {
        uint8_t type;
        uint8_t subType;
        uint16_t length;
        uint32_t partNum;
        uint64_t partStartLba;
        uint64_t partSizeLba;
        uint8_t signature[16];
        uint8_t mbrType;
        uint8_t sigType;
    };
#pragma pack(pop)

    EfiHardDriveDp hdDp{};
    hdDp.type = 0x04;
    hdDp.subType = 0x01;
    hdDp.length = sizeof(EfiHardDriveDp);
    hdDp.partNum = pix.PartitionNumber;
    hdDp.partStartLba = static_cast<uint64_t>(pix.StartingOffset.QuadPart) / sectorSize;
    hdDp.partSizeLba = static_cast<uint64_t>(pix.PartitionLength.QuadPart) / sectorSize;
    std::memcpy(hdDp.signature, &pix.Gpt.PartitionId, 16);
    hdDp.mbrType = 0x02;
    hdDp.sigType = 0x02;

    const std::wstring efiRelPath = L"\\EFI\\AntiRAT_Rescue\\bootmgfw.efi";
    uint16_t fpBytes = static_cast<uint16_t>((efiRelPath.size() + 1) * sizeof(wchar_t));
    uint16_t fpNodeLen = static_cast<uint16_t>(4 + fpBytes);

    std::vector<uint8_t> dpBuf;
    dpBuf.insert(dpBuf.end(), reinterpret_cast<const uint8_t*>(&hdDp),
                 reinterpret_cast<const uint8_t*>(&hdDp) + sizeof(hdDp));
    uint8_t fpHdr[4] = {0x04, 0x04, static_cast<uint8_t>(fpNodeLen & 0xFF), static_cast<uint8_t>(fpNodeLen >> 8)};
    dpBuf.insert(dpBuf.end(), fpHdr, fpHdr + 4);
    dpBuf.insert(dpBuf.end(), reinterpret_cast<const uint8_t*>(efiRelPath.c_str()),
                 reinterpret_cast<const uint8_t*>(efiRelPath.c_str()) + fpBytes);
    uint8_t endNode[4] = {0x7F, 0xFF, 0x04, 0x00};
    dpBuf.insert(dpBuf.end(), endNode, endNode + 4);

    const std::wstring desc = L"AntiRAT Rescue";
    uint32_t attrs = 1;
    uint16_t dpLen = static_cast<uint16_t>(dpBuf.size());

    std::vector<uint8_t> loadOpt;
    loadOpt.insert(loadOpt.end(), reinterpret_cast<const uint8_t*>(&attrs),
                   reinterpret_cast<const uint8_t*>(&attrs) + 4);
    loadOpt.insert(loadOpt.end(), reinterpret_cast<const uint8_t*>(&dpLen),
                   reinterpret_cast<const uint8_t*>(&dpLen) + 2);
    loadOpt.insert(loadOpt.end(), reinterpret_cast<const uint8_t*>(desc.c_str()),
                   reinterpret_cast<const uint8_t*>(desc.c_str()) + (desc.size() + 1) * sizeof(wchar_t));
    loadOpt.insert(loadOpt.end(), dpBuf.begin(), dpBuf.end());

    wchar_t slotName[16]{};
    wsprintfW(slotName, L"Boot%04X", kRescueBootSlot);
    if (!SetFirmwareEnvironmentVariableW(slotName, kEfiGlobalGuid, loadOpt.data(), static_cast<DWORD>(loadOpt.size()))) {
        return false;
    }
    uint16_t nextId = kRescueBootSlot;
    if (!SetFirmwareEnvironmentVariableW(L"BootNext", kEfiGlobalGuid, &nextId, sizeof(nextId))) {
        SetFirmwareEnvironmentVariableW(slotName, kEfiGlobalGuid, nullptr, 0);
        return false;
    }

    outLogs.push_back("[+] Настроен одноразовый обход UEFI NVRAM BootNext -> \\EFI\\AntiRAT_Rescue\\bootmgfw.efi (в обход заражённого ESP и с поддержкой Secure Boot)");
    return true;
}

void CleanupBootRepairArtifacts() {
    if (!IsProcessElevated()) return;
    ClearUefiRescueBootOption();
    std::wstring espRoot = FindEspVolumeRoot();
    if (!espRoot.empty()) {
        std::error_code ec;
        std::filesystem::remove_all(std::filesystem::path(espRoot) / L"EFI" / L"AntiRAT_Rescue", ec);
    }
    std::filesystem::path repairDir = L"C:\\ProgramData\\AntiRAT\\BootRepair";
    std::error_code ec;
    for (const wchar_t* fname : {L"antirat_winre.wim", L"boot.sdi"}) {
        std::filesystem::path fp = repairDir / fname;
        if (std::filesystem::exists(fp, ec)) {
            std::filesystem::remove(fp, ec);
        }
    }
    std::wstring bcdedit = GetSystem32File(L"bcdedit.exe");
    if (!bcdedit.empty() && std::filesystem::exists(bcdedit)) {
        std::string bcdOut;
        DWORD rc = 1;
        if (RunSystem32CmdCapture(bcdedit, L"/enum all", bcdOut, rc, 8000) && rc == 0) {
            std::istringstream iss(bcdOut);
            std::string line, lastId;
            while (std::getline(iss, line)) {
                if (line.find('{') != std::string::npos) {
                    std::smatch m;
                    std::regex rx(R"((\{[0-9a-fA-F-]{32,40}\}))");
                    if (std::regex_search(line, m, rx)) lastId = m[1].str();
                }
                if (line.find("AntiRAT WinRE Repair") != std::string::npos && !lastId.empty()) {
                    std::string delOut;
                    DWORD delRc = 1;
                    RunSystem32CmdCapture(bcdedit, L"/delete " + Utf8ToWide(lastId) + L" /f", delOut, delRc, 8000);
                    lastId.clear();
                }
            }
        }
    }
}

}

void BootkitScanner::CheckCodeIntegrityAndSecureBoot(std::vector<Finding>& out, BootBaselineStatus& st) const {
    struct SysCodeIntegrityInfo {
        ULONG Length;
        ULONG CodeIntegrityOptions;
    };
    using FnNtQuerySys = LONG(NTAPI*)(ULONG, PVOID, ULONG, PULONG);
    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    auto pNtQ = reinterpret_cast<FnNtQuerySys>(reinterpret_cast<void*>(GetProcAddress(hNtdll, "NtQuerySystemInformation")));
    if (pNtQ) {
        SysCodeIntegrityInfo ci{sizeof(SysCodeIntegrityInfo), 0};
        ULONG retLen = 0;
        if (pNtQ(0x67, &ci, sizeof(ci), &retLen) == 0) {
            if (ci.CodeIntegrityOptions & 0x02) {
                st.test_signing_active = true;
                Finding f;
                f.category = Category::BOOTKIT_INTEGRITY;
                f.severity = Severity::CRITICAL;
                f.family = "Bootkit.CodeIntegrity.TestSigning";
                f.target = "Kernel CodeIntegrity (TESTSIGNING)";
                f.reason = "Ядро Windows запущено в режиме TestSigning — разрешена загрузка неподписанных драйверов и буткитов";
                f.boot_reboot_needed = true;
                f.boot_repair_action = L"bcd_restore_integrity";
                out.push_back(std::move(f));
            }
            if (ci.CodeIntegrityOptions & 0x80) {
                st.debug_mode_active = true;
                Finding f;
                f.category = Category::BOOTKIT_INTEGRITY;
                f.severity = Severity::HIGH;
                f.family = "Bootkit.CodeIntegrity.DebugMode";
                f.target = "Kernel CodeIntegrity (DEBUG)";
                f.reason = "Включена отладка ядра при загрузке Windows";
                f.boot_reboot_needed = true;
                f.boot_repair_action = L"bcd_restore_integrity";
                out.push_back(std::move(f));
            }
        }
    }

    HKEY hSb = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State",
                      0, KEY_READ | KEY_WOW64_64KEY, &hSb) == ERROR_SUCCESS) {
        DWORD sbVal = 0, sz = sizeof(sbVal), tp = 0;
        if (RegQueryValueExW(hSb, L"UEFISecureBootEnabled", nullptr, &tp, reinterpret_cast<LPBYTE>(&sbVal), &sz) == ERROR_SUCCESS &&
            tp == REG_DWORD) {
            st.secure_boot_enabled = (sbVal != 0);
        }
        RegCloseKey(hSb);
    }

    if (st.secure_boot_enabled && IsProcessElevated()) {
        bool dbxReadOk = false;
        bool hasProdPca2011 = ReadUefiDbxHasProdPca2011(dbxReadOk);
        if (dbxReadOk && !hasProdPca2011) {
            Finding f;
            f.category = Category::BOOTKIT_INTEGRITY;
            f.severity = Severity::HIGH;
            f.family = "SecureBoot.CVE_2022_21894_BatonDrop";
            f.target = "UEFI dbx (Windows Production PCA 2011)";
            f.reason = "В списке отзыва UEFI dbx не отозван устаревший сертификат Windows Production PCA 2011 (риск обхода Secure Boot буткитами BlackLotus/BlackX по CVE-2022-21894)";
            f.boot_reboot_needed = true;
            f.boot_repair_action = L"apply_dbx_batondrop_fix";
            out.push_back(std::move(f));
        }
    }
}

void BootkitScanner::CheckTpmMeasuredBoot(std::vector<Finding>& out, BootBaselineStatus& st) const {
    std::wstring tbsPath = GetSystem32File(L"tbs.dll");
    HMODULE hTbs = LoadLibraryExW(tbsPath.c_str(), nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!hTbs) return;

    struct TbsCtxParams2 {
        uint32_t version;
        uint32_t flags;
    };
    using FnTbsCreate = uint32_t(WINAPI*)(const TbsCtxParams2*, void**);
    using FnTbsLog = uint32_t(WINAPI*)(void*, uint8_t*, uint32_t*);
    using FnTbsClose = uint32_t(WINAPI*)(void*);

    auto pCreate = reinterpret_cast<FnTbsCreate>(reinterpret_cast<void*>(GetProcAddress(hTbs, "Tbsi_Context_Create")));
    auto pGetLog = reinterpret_cast<FnTbsLog>(reinterpret_cast<void*>(GetProcAddress(hTbs, "Tbsi_Get_TCG_Log")));
    auto pClose  = reinterpret_cast<FnTbsClose>(reinterpret_cast<void*>(GetProcAddress(hTbs, "Tbsip_Context_Close")));

    std::vector<uint8_t> logBuf;
    if (pCreate && pGetLog && pClose) {
        TbsCtxParams2 params{2, 0x06};
        void* hCtx = nullptr;
        if (pCreate(&params, &hCtx) == 0 && hCtx) {
            uint32_t logSz = 0;
            pGetLog(hCtx, nullptr, &logSz);
            if (logSz > 64 && logSz <= 2 * 1024 * 1024) {
                logBuf.resize(logSz);
                if (pGetLog(hCtx, logBuf.data(), &logSz) == 0 && logSz > 64) {
                    logBuf.resize(logSz);
                    st.tpm_available = true;
                    st.tpm_boot_digest = Sha256Bytes(logBuf.data(), std::min<size_t>(logSz, 256 * 1024));
                } else {
                    logBuf.clear();
                }
            }
            pClose(hCtx);
        }
    }
    FreeLibrary(hTbs);

    if (logBuf.size() < 64) return;
    uint32_t ev0Type = 0, ev0Sz = 0;
    std::memcpy(&ev0Type, logBuf.data() + 4, 4);
    std::memcpy(&ev0Sz, logBuf.data() + 28, 4);
    size_t pos = 32ULL + ev0Sz;
    if (ev0Type != 3 || ev0Sz < 28 || pos > logBuf.size()) return;
    if (std::memcmp(logBuf.data() + 32, "Spec ID Event03", 15) != 0) return;

    struct AlgSz {
        uint16_t id;
        uint16_t dsz;
    };
    std::vector<AlgSz> algs;
    uint32_t numAlgs = 0;
    std::memcpy(&numAlgs, logBuf.data() + 32 + 24, 4);
    size_t apos = 32 + 28;
    for (uint32_t i = 0; i < numAlgs && apos + 4 <= pos; ++i) {
        AlgSz a{};
        std::memcpy(&a.id, logBuf.data() + apos, 2);
        std::memcpy(&a.dsz, logBuf.data() + apos + 2, 2);
        algs.push_back(a);
        apos += 4;
    }
    auto algLen = [&](uint16_t id) -> uint16_t {
        for (const auto& a : algs) {
            if (a.id == id) return a.dsz;
        }
        if (id == 0x0004) return 20;
        if (id == 0x000B) return 32;
        if (id == 0x000C) return 48;
        if (id == 0x000D) return 64;
        return 0;
    };

    int bootmgfwLoads = 0;
    bool seenWindowsOrFallbackLoader = false;
    bool filelessEfiAfterBootmgr = false;

    while (pos + 12 <= logBuf.size()) {
        uint32_t pcrIdx = 0, evType = 0, dCount = 0;
        std::memcpy(&pcrIdx, logBuf.data() + pos, 4);
        std::memcpy(&evType, logBuf.data() + pos + 4, 4);
        std::memcpy(&dCount, logBuf.data() + pos + 8, 4);
        if (dCount > 16) break;

        size_t cur = pos + 12;
        std::string sha256Hex;
        bool corrupt = false;
        for (uint32_t c = 0; c < dCount; ++c) {
            if (cur + 2 > logBuf.size()) {
                corrupt = true;
                break;
            }
            uint16_t aid = 0;
            std::memcpy(&aid, logBuf.data() + cur, 2);
            cur += 2;
            uint16_t dsz = algLen(aid);
            if (dsz == 0 || cur + dsz > logBuf.size()) {
                corrupt = true;
                break;
            }
            if (aid == 0x000B) {
                sha256Hex = BytesToHexLower(logBuf.data() + cur, dsz);
            }
            cur += dsz;
        }
        if (corrupt || cur + 4 > logBuf.size()) break;

        uint32_t eLen = 0;
        std::memcpy(&eLen, logBuf.data() + cur, 4);
        cur += 4;
        if (cur + eLen > logBuf.size()) break;

        if (pcrIdx == 4 && evType == 0x80000003u) {
            std::string pathLow;
            for (size_t k = 0; k + 1 < eLen; k += 2) {
                uint8_t lo = logBuf[cur + k];
                uint8_t hi = logBuf[cur + k + 1];
                if (hi == 0 && lo >= 32 && lo < 127) {
                    char ch = static_cast<char>(lo);
                    if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch + 32);
                    pathLow.push_back(ch);
                }
            }
            if (pathLow.find("bootmgfw.efi") != std::string::npos) {
                ++bootmgfwLoads;
                seenWindowsOrFallbackLoader = true;
                if (!sha256Hex.empty()) {
                    st.pcr4_bootmgfw_auth_digests.push_back(sha256Hex);
                }
            } else if (pathLow.find("bootx64.efi") != std::string::npos ||
                       pathLow.find("bootia32.efi") != std::string::npos) {
                seenWindowsOrFallbackLoader = true;
            } else if (seenWindowsOrFallbackLoader &&
                       pathLow.find(".efi") == std::string::npos &&
                       pathLow.find("\\efi\\") == std::string::npos) {
                filelessEfiAfterBootmgr = true;
            }
        }
        pos = cur + eLen;
    }

    if (bootmgfwLoads >= 2) {
        Finding f;
        f.category = Category::BOOTKIT_INTEGRITY;
        f.severity = Severity::CRITICAL;
        f.family = "Bootkit.TPM.DuplicateBootmgfwLoad";
        f.target = "TPM PCR[4] EV_EFI_BOOT_SERVICES_APPLICATION";
        f.reason = "В аппаратном журнале TPM PCR[4] зафиксирована повторная цепная загрузка bootmgfw.efi (характерно для самооткатывающегося гипервизорного UEFI-буткита)";
        f.boot_reboot_needed = true;
        f.boot_repair_action = L"winre_boot_repair";
        out.push_back(std::move(f));
    }
    if (filelessEfiAfterBootmgr) {
        Finding f;
        f.category = Category::BOOTKIT_INTEGRITY;
        f.severity = Severity::CRITICAL;
        f.family = "Bootkit.TPM.FilelessUefiPayload";
        f.target = "TPM PCR[4] MemoryMapped EFI LoadImage";
        f.reason = "В аппаратном журнале TPM PCR[4] после старта загрузчика зафиксирован безфайловый EFI-образ из памяти";
        f.boot_reboot_needed = true;
        f.boot_repair_action = L"winre_boot_repair";
        out.push_back(std::move(f));
    }
}

void BootkitScanner::CheckBcdIntegrity(std::vector<Finding>& out) const {
    HKEY hObjs = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"BCD00000000\\Objects", 0,
                      KEY_READ | KEY_WOW64_64KEY, &hObjs) != ERROR_SUCCESS) {
        return;
    }

    wchar_t objName[128]{};
    for (DWORD idx = 0;; ++idx) {
        DWORD nameLen = 128;
        if (RegEnumKeyExW(hObjs, idx, objName, &nameLen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) {
            break;
        }
        std::wstring objSub(objName, nameLen);
        std::wstring elemTestPath = objSub + L"\\Elements\\16000048";
        HKEY hElem = nullptr;
        if (RegOpenKeyExW(hObjs, elemTestPath.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &hElem) == ERROR_SUCCESS) {
            uint8_t val = 0;
            DWORD vsz = sizeof(val), tp = 0;
            if (RegQueryValueExW(hElem, L"Element", nullptr, &tp, &val, &vsz) == ERROR_SUCCESS && val != 0) {
                Finding f;
                f.category = Category::BOOTKIT_INTEGRITY;
                f.severity = Severity::CRITICAL;
                f.family = "Bootkit.BCD.NoIntegrityChecks";
                f.target = "HKLM\\BCD00000000\\Objects\\" + WideToUtf8(objSub) + "\\16000048";
                f.reason = "В хранилище BCD отключена проверка целостности загрузки (nointegritychecks)";
                f.reg_value = objSub;
                f.boot_reboot_needed = true;
                f.boot_repair_action = L"bcd_restore_integrity";
                out.push_back(std::move(f));
            }
            RegCloseKey(hElem);
        }

        std::wstring elemPathKey = objSub + L"\\Elements\\12000002";
        if (RegOpenKeyExW(hObjs, elemPathKey.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &hElem) == ERROR_SUCCESS) {
            wchar_t pbuf[512]{};
            DWORD psz = sizeof(pbuf) - sizeof(wchar_t), tp = 0;
            if (RegQueryValueExW(hElem, L"Element", nullptr, &tp, reinterpret_cast<LPBYTE>(pbuf), &psz) == ERROR_SUCCESS &&
                tp == REG_SZ) {
                std::wstring pLow = ToLowerW(pbuf);
                bool isDualBootLinux = (pLow.find(L"\\efi\\kali\\") != std::wstring::npos ||
                                        pLow.find(L"\\efi\\ubuntu\\") != std::wstring::npos ||
                                        pLow.find(L"\\efi\\debian\\") != std::wstring::npos ||
                                        pLow.find(L"\\efi\\fedora\\") != std::wstring::npos ||
                                        pLow.find(L"\\efi\\arch\\") != std::wstring::npos ||
                                        pLow.find(L"\\efi\\refind\\") != std::wstring::npos);
                if (!isDualBootLinux &&
                    pLow.find(L".efi") != std::wstring::npos &&
                    pLow.find(L"\\windows\\system32\\winload.efi") == std::wstring::npos &&
                    pLow.find(L"\\windows\\system32\\winresume.efi") == std::wstring::npos &&
                    pLow.find(L"\\efi\\microsoft\\boot\\bootmgfw.efi") == std::wstring::npos &&
                    pLow.find(L"\\windows\\system32\\boot\\winload.efi") == std::wstring::npos &&
                    pLow.find(L"\\efi\\microsoft\\boot\\memtest.efi") == std::wstring::npos) {
                    Finding f;
                    f.category = Category::BOOTKIT_INTEGRITY;
                    f.severity = Severity::HIGH;
                    f.family = "Bootkit.BCD.CustomBootloaderPath";
                    f.target = "BCD " + WideToUtf8(objSub) + " -> " + WideToUtf8(pbuf);
                    f.reason = "Нестандартный путь EFI-загрузчика в BCD: " + WideToUtf8(pbuf);
                    f.boot_reboot_needed = true;
                    out.push_back(std::move(f));
                }
            }
            RegCloseKey(hElem);
        }
    }
    RegCloseKey(hObjs);
}

void BootkitScanner::CheckEspEfiBinaries(std::vector<Finding>& out, BootBaselineStatus& st) const {
    if (!IsProcessElevated()) return;
    std::wstring espRoot = FindEspVolumeRoot();
    if (espRoot.empty()) return;
    st.esp_checked = true;

    wchar_t winDir[MAX_PATH]{};
    if (GetWindowsDirectoryW(winDir, MAX_PATH) == 0) return;
    std::filesystem::path winBootMgfw = std::filesystem::path(winDir) / L"Boot" / L"EFI" / L"bootmgfw.efi";
    std::filesystem::path espBootMgfw = std::filesystem::path(espRoot) / L"EFI" / L"Microsoft" / L"Boot" / L"bootmgfw.efi";

    if (std::filesystem::exists(winBootMgfw)) {
        st.win_bootmgfw_sha256 = Sha256File(winBootMgfw);
    }
    if (std::filesystem::exists(espBootMgfw)) {
        st.esp_bootmgfw_sha256 = Sha256File(espBootMgfw);
        st.esp_bootmgfw_auth_sha256 = ComputePeAuthenticodeSha256(espBootMgfw);
        TrustStatus tr = VerifyFileTrust(espBootMgfw.wstring());
        bool isLegacyShim = false;
        HasUefiCaEmbeddedSignature(espBootMgfw, &isLegacyShim);
        bool winTrusted = std::filesystem::exists(winBootMgfw) && VerifyFileTrust(winBootMgfw.wstring()) == TrustStatus::TRUSTED_MICROSOFT;
        if (tr == TrustStatus::UNSIGNED || tr == TrustStatus::INVALID_SIGNATURE) {
            if (isLegacyShim) {
                Finding f;
                f.category = Category::BOOTKIT_INTEGRITY;
                f.severity = Severity::CRITICAL;
                f.family = "Bootkit.ESP.VulnerableShim";
                f.target = WideToUtf8(espBootMgfw.wstring());
                f.reason = "Подмена bootmgfw.efi на устаревший сторонний UEFI-шим (вектор обхода Secure Boot уровня hyper-reV/BlackLotus)";
                f.boot_reboot_needed = true;
                f.boot_repair_action = L"restore_esp_bootmgfw";
                out.push_back(std::move(f));
            } else {
                Finding f;
                f.category = Category::BOOTKIT_INTEGRITY;
                f.severity = Severity::CRITICAL;
                f.family = "Bootkit.ESP.BootmgfwTampered";
                f.target = WideToUtf8(espBootMgfw.wstring());
                f.reason = "Нарушена цифровая подпись системного загрузчика bootmgfw.efi на разделе ESP";
                f.boot_reboot_needed = true;
                f.boot_repair_action = L"restore_esp_bootmgfw";
                out.push_back(std::move(f));
            }
        } else if (isLegacyShim) {
            Finding f;
            f.category = Category::BOOTKIT_INTEGRITY;
            f.severity = Severity::CRITICAL;
            f.family = "Bootkit.ESP.VulnerableShim";
            f.target = WideToUtf8(espBootMgfw.wstring());
            f.reason = "Подмена bootmgfw.efi на устаревший сторонний UEFI-шим (подпись UEFI Driver Publisher при размере <500 КБ)";
            f.boot_reboot_needed = true;
            f.boot_repair_action = L"restore_esp_bootmgfw";
            out.push_back(std::move(f));
        } else if (winTrusted && !st.win_bootmgfw_sha256.empty() && !st.esp_bootmgfw_sha256.empty() &&
                   st.win_bootmgfw_sha256 != st.esp_bootmgfw_sha256) {
            uint64_t winVer = 0, espVer = 0;
            bool isDowngrade = GetPeFileVersion64(winBootMgfw, winVer) &&
                               GetPeFileVersion64(espBootMgfw, espVer) &&
                               espVer < winVer;
            Finding f;
            f.category = Category::BOOTKIT_INTEGRITY;
            f.severity = isDowngrade ? Severity::CRITICAL : Severity::HIGH;
            f.family = isDowngrade ? "Bootkit.ESP.DowngradedBootmgfw" : "Bootkit.ESP.BootmgfwMismatch";
            f.target = WideToUtf8(espBootMgfw.wstring());
            f.reason = isDowngrade
                ? "На ESP обнаружен откат bootmgfw.efi на более старую подписанную сборку (атака даунгрейда уровня Baton Drop / BlackX)"
                : "Хеш bootmgfw.efi на разделе ESP отличается от эталонного в C:\\Windows\\Boot\\EFI";
            f.boot_reboot_needed = true;
            f.boot_repair_action = L"restore_esp_bootmgfw";
            out.push_back(std::move(f));
        }
    }

    std::filesystem::path efiRootDir = std::filesystem::path(espRoot) / L"EFI";
    std::error_code efiEc;
    if (!std::filesystem::exists(efiRootDir, efiEc)) return;

    std::set<std::wstring> scannedFiles;
    for (const auto& entry : std::filesystem::recursive_directory_iterator(
             efiRootDir, std::filesystem::directory_options::skip_permission_denied, efiEc)) {
        if (!entry.is_regular_file(efiEc)) continue;
        std::wstring fullLow = ToLowerW(entry.path().wstring());
        if (fullLow.find(L"\\efi\\antirat_rescue\\") != std::wstring::npos) continue;
        if (!scannedFiles.insert(fullLow).second) continue;

        std::wstring fnLow = ToLowerW(entry.path().filename().wstring());
        std::wstring extLow = ToLowerW(entry.path().extension().wstring());
        bool isFallbackBootDir = (fullLow.find(L"\\efi\\boot\\") != std::wstring::npos);
        bool inMsOrBoot = (fullLow.find(L"\\efi\\microsoft\\") != std::wstring::npos || isFallbackBootDir);

        if ((inMsOrBoot && extLow == L".dll") ||
            fnLow == L"cloak.dat" || fnLow == L"cloak64.dat" ||
            fnLow == L"bootmgfw.original.efi" || fnLow == L"bootx64.original.efi" ||
            fnLow == L"backmgfw.efi" ||
            IsAlrmEncryptedContainer(entry.path())) {
            Finding f;
            f.category = Category::BOOTKIT_INTEGRITY;
            f.severity = Severity::CRITICAL;
            f.family = "Bootkit.ESP.PayloadArtifact";
            f.target = WideToUtf8(entry.path().wstring());
            f.reason = "На загрузочном разделе ESP обнаружен нештатный контейнер или модуль гипервизорного буткита";
            f.file_path = entry.path().wstring();
            f.boot_reboot_needed = true;
            f.boot_repair_action = L"winre_boot_repair";
            out.push_back(std::move(f));
            continue;
        }

        if (extLow == L".efi" || extLow == L".bin" || extLow == L".sys" || extLow == L".dll") {
            auto hits = yara_.ScanFile(entry.path(), 16);
            if (!hits.empty()) {
                Finding f;
                f.category = Category::BOOTKIT_INTEGRITY;
                f.severity = Severity::CRITICAL;
                f.family = hits[0].threat_name;
                f.target = WideToUtf8(entry.path().wstring());
                f.reason = "В модуле на разделе ESP обнаружена сигнатура буткита (" + hits[0].rule_name + ")";
                f.file_path = entry.path().wstring();
                f.boot_reboot_needed = true;
                f.boot_repair_action = L"winre_boot_repair";
                out.push_back(std::move(f));
                continue;
            }
        }

        if (extLow != L".efi") continue;
        TrustStatus tr = VerifyFileTrust(entry.path().wstring());
        if (tr == TrustStatus::UNSIGNED || tr == TrustStatus::INVALID_SIGNATURE) {
            if (HasUefiCaEmbeddedSignature(entry.path())) {
                continue;
            }
            Finding f;
            f.category = Category::BOOTKIT_INTEGRITY;
            f.severity = Severity::CRITICAL;
            f.family = "Bootkit.ESP.UnsignedEfi";
            f.target = WideToUtf8(entry.path().wstring());
            f.reason = "В загрузочной области ESP обнаружен неподписанный EFI-модуль";
            f.file_path = entry.path().wstring();
            f.boot_reboot_needed = true;
            f.boot_repair_action = L"winre_boot_repair";
            out.push_back(std::move(f));
        }
    }
}

void BootkitScanner::CheckMbrLba0(std::vector<Finding>& out) const {
    if (!IsProcessElevated()) return;
    const std::wstring pd0 = XOR_W(L"\\\\.\\PhysicalDrive0");
    HANDLE hDisk = CreateFileW(pd0.c_str(), GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                               OPEN_EXISTING, 0, nullptr);
    if (hDisk == INVALID_HANDLE_VALUE) return;

    uint8_t mbr[512]{};
    DWORD got = 0;
    bool readOk = ReadFile(hDisk, mbr, sizeof(mbr), &got, nullptr) != FALSE && got == 512;
    CloseHandle(hDisk);
    if (!readOk) return;

    if (mbr[510] != 0x55 || mbr[511] != 0xAA) return;
    uint8_t partType = mbr[446 + 4];
    if (partType == 0xEE) {
        bool hasNonZeroCode = false;
        for (size_t i = 0; i < 440; ++i) {
            if (mbr[i] != 0) {
                hasNonZeroCode = true;
                break;
            }
        }
        if (hasNonZeroCode) {
            const char* knownWin = "Invalid partition table";
            bool looksStdWin = false;
            for (size_t i = 0; i + 23 < 440; ++i) {
                if (std::memcmp(mbr + i, knownWin, 23) == 0) {
                    looksStdWin = true;
                    break;
                }
            }
            if (!looksStdWin) {
                Finding f;
                f.category = Category::BOOTKIT_INTEGRITY;
                f.severity = Severity::HIGH;
                f.family = "Bootkit.MBR.ProtectiveMbrCode";
                f.target = "\\\\.\\PhysicalDrive0 (LBA 0)";
                f.reason = "В защитном GPT MBR обнаружен нестандартный исполняемый код (возможен MBR/GPT-буткит)";
                f.boot_reboot_needed = true;
                f.boot_repair_action = L"winre_boot_repair";
                out.push_back(std::move(f));
            }
        }
    } else if (partType != 0) {
        std::string mbrStr(reinterpret_cast<const char*>(mbr), 440);
        std::string mbrLow = ToLowerA(mbrStr);
        bool stdBoot = (mbrLow.find("invalid partition table") != std::string::npos ||
                        mbrLow.find("error loading operating system") != std::string::npos ||
                        mbrLow.find("grub") != std::string::npos ||
                        mbrLow.find("syslinux") != std::string::npos ||
                        mbrLow.find("veracrypt") != std::string::npos ||
                        mbrLow.find("truecrypt") != std::string::npos);
        if (!stdBoot) {
            static const char* kMbrLockerHints[] = {
                "blocked", "locked", "unlock", "password", "enter key", "petya",
                "bitcoin", "pay ", "telegram", "decrypt", "pin:"
            };
            for (const char* hint : kMbrLockerHints) {
                if (mbrLow.find(hint) != std::string::npos) {
                    Finding f;
                    f.category = Category::BOOTKIT_INTEGRITY;
                    f.severity = Severity::CRITICAL;
                    f.family = "Winlocker.MBR.CustomBootcode";
                    f.target = "\\\\.\\PhysicalDrive0 (LBA 0 MBR)";
                    f.reason = std::string("В загрузочном секторе LBA 0 обнаружен MBR-винлокер (маркер: ") + hint + ")";
                    f.boot_reboot_needed = true;
                    f.boot_repair_action = L"winre_boot_repair";
                    out.push_back(std::move(f));
                    break;
                }
            }
        }
    }
}

void BootkitScanner::CheckKernelDriversAndByovd(std::vector<Finding>& out) const {
    static const std::set<std::wstring> byovdDrivers = {
        L"iqvw64e.sys", L"rtcore64.sys", L"dbutil_2_3.sys", L"gdrv.sys",
        L"ene.sys", L"zam64.sys", L"aswarpot.sys", L"asrdrv106.sys"
    };
    static const wchar_t* byovdDeviceSymlinks[] = {
        L"RTCore64", L"RTCore32", L"DBUtil_2_3", L"DBUtilDrv2", L"GIO", L"GDrv",
        L"EneIo", L"EneTechIo", L"WinRing0_1_2_0", L"ZAM", L"AswArPot",
        L"AsrDrv106", L"AsrDrv104", L"AsUpIO", L"MsIo", L"Nal", L"iqvw64e"
    };

    std::vector<wchar_t> dosBuf(65536);
    DWORD dosLen = 0;
    while ((dosLen = QueryDosDeviceW(nullptr, dosBuf.data(), static_cast<DWORD>(dosBuf.size()))) == 0 &&
           GetLastError() == ERROR_INSUFFICIENT_BUFFER && dosBuf.size() < 1024 * 1024) {
        dosBuf.resize(dosBuf.size() * 2);
    }
    if (dosLen > 0) {
        const wchar_t* cur = dosBuf.data();
        while (*cur) {
            for (const wchar_t* badDev : byovdDeviceSymlinks) {
                if (_wcsicmp(cur, badDev) == 0) {
                    Finding f;
                    f.category = Category::BOOTKIT_INTEGRITY;
                    f.severity = Severity::HIGH;
                    f.family = "Bootkit.Driver.BYOVD_Device";
                    f.target = "\\\\.\\" + WideToUtf8(cur);
                    f.reason = "Обнаружено активное ядерное устройство уязвимого BYOVD-драйвера (" + WideToUtf8(cur) + "), возможно переименованного на диске";
                    f.boot_reboot_needed = true;
                    f.boot_repair_action = L"winre_boot_repair";
                    out.push_back(std::move(f));
                    break;
                }
            }
            cur += wcslen(cur) + 1;
        }
    }

    std::set<std::wstring> reportedFiles;
    LPVOID drivers[1024]{};
    DWORD cbNeeded = 0;
    if (EnumDeviceDrivers(drivers, sizeof(drivers), &cbNeeded)) {
        DWORD count = std::min<DWORD>(cbNeeded / sizeof(LPVOID), 1024);
        for (DWORD i = 0; i < count; ++i) {
            wchar_t pathBuf[MAX_PATH * 2]{};
            if (GetDeviceDriverFileNameW(drivers[i], pathBuf, MAX_PATH * 2) == 0) continue;
            std::wstring norm = NormalizeDriverImagePath(pathBuf);
            if (norm.empty()) continue;
            std::wstring normLow = ToLowerW(norm);
            std::wstring fname = ToLowerW(std::filesystem::path(norm).filename().wstring());
            if (byovdDrivers.count(fname) > 0 && reportedFiles.insert(normLow).second) {
                Finding f;
                f.category = Category::BOOTKIT_INTEGRITY;
                f.severity = Severity::HIGH;
                f.family = "Bootkit.Driver.BYOVD";
                f.target = WideToUtf8(norm);
                f.reason = "В ядре загружен известный уязвимый BYOVD-драйвер (" + WideToUtf8(fname) + "), используемый для обхода DSE и отключения защиты";
                f.file_path = norm;
                f.boot_reboot_needed = true;
                out.push_back(std::move(f));
            } else if (normLow.find(L"\\windows\\system32\\drivers\\") == std::wstring::npos &&
                       std::filesystem::exists(norm)) {
                bool isLegitHwMonInProgFiles =
                    (normLow.find(L"\\program files\\") != std::wstring::npos ||
                     normLow.find(L"\\program files (x86)\\") != std::wstring::npos) &&
                    (fname == L"openhardwaremonitorlib.sys" || fname == L"librehardwaremonitorlib.sys");
                std::string mk;
                if (!isLegitHwMonInProgFiles &&
                    VerifyFileTrust(norm) != TrustStatus::TRUSTED_MICROSOFT &&
                    HasByovdInternalMarkers(norm, mk) &&
                    reportedFiles.insert(normLow).second) {
                    Finding f;
                    f.category = Category::BOOTKIT_INTEGRITY;
                    f.severity = Severity::HIGH;
                    f.family = "Bootkit.Driver.BYOVD_Renamed";
                    f.target = WideToUtf8(norm);
                    f.reason = "Обнаружен переименованный уязвимый BYOVD-драйвер в ядре (маркер: " + mk + ")";
                    f.file_path = norm;
                    f.boot_reboot_needed = true;
                    f.boot_repair_action = L"winre_boot_repair";
                    out.push_back(std::move(f));
                }
            }
        }
    }

    HKEY hSvcs = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services", 0,
                      KEY_READ | KEY_WOW64_64KEY, &hSvcs) != ERROR_SUCCESS) {
        return;
    }

    wchar_t svcName[256]{};
    for (DWORD idx = 0;; ++idx) {
        DWORD nlen = 256;
        if (RegEnumKeyExW(hSvcs, idx, svcName, &nlen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) {
            break;
        }
        std::wstring sname(svcName, nlen);
        HKEY hS = nullptr;
        if (RegOpenKeyExW(hSvcs, sname.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &hS) != ERROR_SUCCESS) continue;

        DWORD svcType = 0, startType = 99, tsz = sizeof(DWORD);
        RegQueryValueExW(hS, L"Type", nullptr, nullptr, reinterpret_cast<LPBYTE>(&svcType), &tsz);
        tsz = sizeof(DWORD);
        RegQueryValueExW(hS, L"Start", nullptr, nullptr, reinterpret_cast<LPBYTE>(&startType), &tsz);

        if ((svcType == 1 || svcType == 2) && startType <= 3) {
            wchar_t imgBuf[1024]{};
            DWORD isz = sizeof(imgBuf) - sizeof(wchar_t), tp = 0;
            if (RegQueryValueExW(hS, L"ImagePath", nullptr, &tp, reinterpret_cast<LPBYTE>(imgBuf), &isz) == ERROR_SUCCESS &&
                (tp == REG_SZ || tp == REG_EXPAND_SZ)) {
                std::wstring drvPath = NormalizeDriverImagePath(imgBuf);
                std::wstring drvLow = ToLowerW(drvPath);
                std::wstring fname = ToLowerW(std::filesystem::path(drvPath).filename().wstring());
                if (byovdDrivers.count(fname) > 0 && reportedFiles.insert(drvLow).second) {
                    Finding f;
                    f.category = Category::BOOTKIT_INTEGRITY;
                    f.severity = Severity::HIGH;
                    f.family = "Bootkit.Driver.BYOVD";
                    f.target = "Driver " + WideToUtf8(sname) + " -> " + WideToUtf8(drvPath);
                    f.reason = "В системе зарегистрирован уязвимый BYOVD-модуль (" + WideToUtf8(fname) + ")";
                    f.service_name = sname;
                    f.file_path = drvPath;
                    f.boot_reboot_needed = true;
                    out.push_back(std::move(f));
                } else if (std::filesystem::exists(drvPath)) {
                    bool isLegitHwMonInProgFiles =
                        (drvLow.find(L"\\program files\\") != std::wstring::npos ||
                         drvLow.find(L"\\program files (x86)\\") != std::wstring::npos) &&
                        (fname == L"openhardwaremonitorlib.sys" || fname == L"librehardwaremonitorlib.sys");
                    std::string mk;
                    if (!isLegitHwMonInProgFiles &&
                        drvLow.find(L"\\windows\\system32\\drivers\\") == std::wstring::npos &&
                        VerifyFileTrust(drvPath) != TrustStatus::TRUSTED_MICROSOFT &&
                        HasByovdInternalMarkers(drvPath, mk) &&
                        reportedFiles.insert(drvLow).second) {
                        Finding f;
                        f.category = Category::BOOTKIT_INTEGRITY;
                        f.severity = Severity::HIGH;
                        f.family = "Bootkit.Driver.BYOVD_Renamed";
                        f.target = "Driver " + WideToUtf8(sname) + " -> " + WideToUtf8(drvPath);
                        f.reason = "Зарегистрирован переименованный уязвимый BYOVD-драйвер (маркер: " + mk + ")";
                        f.service_name = sname;
                        f.file_path = drvPath;
                        f.boot_reboot_needed = true;
                        f.boot_repair_action = L"winre_boot_repair";
                        out.push_back(std::move(f));
                    } else if (IsUserWritableSuspiciousPath(drvPath) &&
                               (startType <= 2 || VerifyFileTrust(drvPath) == TrustStatus::UNSIGNED ||
                                VerifyFileTrust(drvPath) == TrustStatus::INVALID_SIGNATURE)) {
                        TrustStatus tr = VerifyFileTrust(drvPath);
                        if (tr == TrustStatus::UNSIGNED || tr == TrustStatus::INVALID_SIGNATURE) {
                            Finding f;
                            f.category = Category::BOOTKIT_INTEGRITY;
                            f.severity = Severity::CRITICAL;
                            f.family = "Bootkit.Driver.UntrustedKernelDriver";
                            f.target = "Driver " + WideToUtf8(sname) + " -> " + WideToUtf8(drvPath);
                            f.reason = "Неподписанный ядерный драйвер в пользовательской директории";
                            f.service_name = sname;
                            f.file_path = drvPath;
                            f.boot_reboot_needed = true;
                            out.push_back(std::move(f));
                        }
                    }
                }
            }
        }
        RegCloseKey(hS);
    }
    RegCloseKey(hSvcs);
}

void BootkitScanner::CheckAndUpdateBaseline(std::vector<Finding>& out, const BootBaselineStatus& st) const {
    if (!IsProcessElevated()) return;
    std::filesystem::path baseDir = L"C:\\ProgramData\\AntiRAT";
    HardenDirectoryAdminOnly(baseDir);
    std::filesystem::path baseFile = baseDir / L"boot_baseline.json";

    std::string key = ReadMachineGuid();
    std::string curPayload = st.tpm_boot_digest + "|" + st.esp_bootmgfw_sha256 + "|" + st.win_bootmgfw_sha256;
    std::string curHmac = ComputeHmacSha256(key, curPayload);

    if (!std::filesystem::exists(baseFile)) {
        if (out.empty() && !st.win_bootmgfw_sha256.empty()) {
            HANDLE hOut = CreateFileW(baseFile.c_str(), GENERIC_WRITE, 0, nullptr,
                                      CREATE_NEW, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
            if (hOut != INVALID_HANDLE_VALUE) {
                std::string data = curPayload + "\n" + curHmac + "\n";
                DWORD wr = 0;
                WriteFile(hOut, data.data(), static_cast<DWORD>(data.size()), &wr, nullptr);
                CloseHandle(hOut);
            }
        }
        return;
    }

    DWORD bAttr = GetFileAttributesW(baseFile.c_str());
    if (bAttr == INVALID_FILE_ATTRIBUTES || (bAttr & FILE_ATTRIBUTE_REPARSE_POINT)) return;
    std::ifstream fin(baseFile);
    std::string oldPayload, oldHmac;
    std::getline(fin, oldPayload);
    std::getline(fin, oldHmac);
    if (oldPayload.empty() || ComputeHmacSha256(key, oldPayload) != oldHmac) {
        return;
    }

    std::vector<std::string> oldParts, curParts;
    {
        std::istringstream ss(oldPayload);
        std::string tok;
        while (std::getline(ss, tok, '|')) oldParts.push_back(tok);
    }
    {
        std::istringstream ss(curPayload);
        std::string tok;
        while (std::getline(ss, tok, '|')) curParts.push_back(tok);
    }
    if (oldParts.size() >= 3 && curParts.size() >= 3) {
        if (!oldParts[0].empty() && !curParts[0].empty() &&
            oldParts[0] != curParts[0] &&
            oldParts[1] == curParts[1] &&
            !curParts[1].empty()) {
            Finding f;
            f.category = Category::BOOTKIT_INTEGRITY;
            f.severity = Severity::HIGH;
            f.family = "Bootkit.Stealth.TpmBootDrift";
            f.target = "TPM TCG Log vs Baseline";
            f.reason = "Журнал измерений TPM TCG изменился при неизменном файле bootmgfw.efi на диске (проверьте UEFI-модули)";
            f.boot_reboot_needed = true;
            f.boot_repair_action = L"winre_boot_repair";
            out.push_back(std::move(f));
        }
    }
}

std::vector<Finding> BootkitScanner::RunAll(BootBaselineStatus* out_status) const {
    CleanupBootRepairArtifacts();
    std::vector<Finding> out;
    BootBaselineStatus st{};
    CheckCodeIntegrityAndSecureBoot(out, st);
    CheckTpmMeasuredBoot(out, st);
    CheckBcdIntegrity(out);
    CheckEspEfiBinaries(out, st);
    CheckMbrLba0(out);
    CheckKernelDriversAndByovd(out);
    CheckAndUpdateBaseline(out, st);
    if (out_status) *out_status = st;
    return out;
}

bool BootkitScanner::RemediateWithReboot(const std::vector<Finding>& findings,
                                         bool trigger_reboot,
                                         bool force_winre_once,
                                         std::vector<std::string>& out_logs,
                                         const YaraEngine* yara) {
    if (!IsProcessElevated()) {
        out_logs.push_back("[-] Для лечения загрузочной области требуются права Администратора.");
        return false;
    }

    bool anyOk = false;
    bool needBcdReset = false;
    bool needEspRestore = false;
    bool needDbxBatonDropPatch = false;
    bool needWinRe = force_winre_once;

    for (const auto& f : findings) {
        if (f.category != Category::BOOTKIT_INTEGRITY) continue;

        if (!f.service_name.empty()) {
            HKEY hS = nullptr;
            std::wstring sub = L"SYSTEM\\CurrentControlSet\\Services\\" + f.service_name;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub.c_str(), 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &hS) == ERROR_SUCCESS) {
                DWORD disabled = 4;
                if (RegSetValueExW(hS, L"Start", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&disabled), sizeof(DWORD)) == ERROR_SUCCESS) {
                    out_logs.push_back("[+] Драйвер " + WideToUtf8(f.service_name) + " отключён (Start=4 до перезагрузки)");
                    anyOk = true;
                }
                RegCloseKey(hS);
            }
        }
        if (!f.file_path.empty() && std::filesystem::exists(f.file_path)) {
            if (MoveFileExW(f.file_path.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT)) {
                out_logs.push_back("[+] Файл " + WideToUtf8(f.file_path) + " поставлен в очередь раннего удаления до старта Windows");
                anyOk = true;
            }
        }
        if (f.boot_repair_action == L"bcd_restore_integrity") needBcdReset = true;
        if (f.boot_repair_action == L"restore_esp_bootmgfw") needEspRestore = true;
        if (f.boot_repair_action == L"apply_dbx_batondrop_fix") needDbxBatonDropPatch = true;
        if (f.boot_repair_action == L"winre_boot_repair") needWinRe = true;
    }

    if (needDbxBatonDropPatch) {
        HKEY hSb = nullptr;
        if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\SecureBoot",
                            0, nullptr, 0, KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY,
                            nullptr, &hSb, nullptr) == ERROR_SUCCESS && hSb) {
            DWORD curVal = 0, csz = sizeof(curVal), ctp = 0;
            if (RegQueryValueExW(hSb, L"AvailableUpdates", nullptr, &ctp, reinterpret_cast<LPBYTE>(&curVal), &csz) != ERROR_SUCCESS || ctp != REG_DWORD) {
                curVal = 0;
            }
            DWORD nextVal = curVal | 0x5944u;
            if (RegSetValueExW(hSb, L"AvailableUpdates", 0, REG_DWORD,
                               reinterpret_cast<const BYTE*>(&nextVal), sizeof(nextVal)) == ERROR_SUCCESS) {
                anyOk = true;
                out_logs.push_back("[+] Выставлен SecureBoot AvailableUpdates=0x5944 (отзыв Windows Production PCA 2011)");
            }
            RegCloseKey(hSb);
        }
        std::wstring schtasks = GetSystem32File(L"schtasks.exe");
        if (!schtasks.empty() && std::filesystem::exists(schtasks)) {
            std::string stOut;
            DWORD stRc = 1;
            if (RunSystem32CmdCapture(schtasks, L"/Run /TN \"\\Microsoft\\Windows\\PI\\Secure-Boot-Update\"", stOut, stRc, 8000) && stRc == 0) {
                anyOk = true;
                out_logs.push_back("[+] Запущена системная задача \\Microsoft\\Windows\\PI\\Secure-Boot-Update (применится при перезагрузке)");
            }
        }
    }

    std::wstring bcdedit = GetSystem32File(L"bcdedit.exe");
    if (needBcdReset && std::filesystem::exists(bcdedit)) {
        std::set<std::wstring> bcdTargets = {L"{current}", L"{default}", L"{bootmgr}", L"{globalsettings}"};
        std::wregex guidRx(L"^\\{[0-9a-fA-F-]{32,40}\\}$");
        for (const auto& f : findings) {
            if (f.category == Category::BOOTKIT_INTEGRITY && !f.reg_value.empty() && std::regex_match(f.reg_value, guidRx)) {
                bcdTargets.insert(f.reg_value);
            }
        }
        for (const auto& tgt : bcdTargets) {
            for (const wchar_t* valName : {L"testsigning", L"nointegritychecks", L"debug"}) {
                std::string txt;
                DWORD rc = 1;
                if (RunSystem32CmdCapture(bcdedit, L"/deletevalue " + tgt + L" " + valName, txt, rc, 8000) && rc == 0) {
                    anyOk = true;
                }
            }
        }
        for (const wchar_t* arg : {
                 L"/set {current} testsigning off",
                 L"/set {current} nointegritychecks off",
                 L"/set {current} debug off"}) {
            std::string txt;
            DWORD rc = 1;
            if (RunSystem32CmdCapture(bcdedit, arg, txt, rc, 8000) && rc == 0) {
                anyOk = true;
            }
        }
        out_logs.push_back("[+] Параметры проверки подписей BCD сброшены в штатный режим");
    }

    if (needEspRestore) {
        std::wstring espRoot = FindEspVolumeRoot();
        std::filesystem::path winBootMgfw = FindVerifiedMicrosoftBootmgfw();
        if (!espRoot.empty() && !winBootMgfw.empty()) {
            std::filesystem::path espBootMgfw = std::filesystem::path(espRoot) / L"EFI" / L"Microsoft" / L"Boot" / L"bootmgfw.efi";
            if (CopyFileExW(winBootMgfw.c_str(), espBootMgfw.c_str(), nullptr, nullptr, nullptr, 0)) {
                out_logs.push_back("[+] Эталонный Microsoft bootmgfw.efi восстановлен на разделе ESP");
                anyOk = true;
            } else {
                out_logs.push_back("[*] Живая перезапись bootmgfw.efi заблокирована — эскалация в автономный UEFI BootNext -> WinRE");
                needWinRe = true;
            }
        }
    }

    if (needWinRe && std::filesystem::exists(bcdedit)) {
        if (IsSystemDriveBitLockerProtected()) {
            out_logs.push_back("[!] Обнаружен BitLocker на диске C: — автозапуск WinRE пропущен во избежание запроса ключа восстановления.");
        } else {
            std::wstring reagentc = GetSystem32File(L"reagentc.exe");
            std::wstring dism = GetSystem32File(L"dism.exe");
            std::string reOut;
            DWORD reRc = 1;
            std::filesystem::path srcWinReWim;
            if (!reagentc.empty() && RunSystem32CmdCapture(reagentc, L"/info", reOut, reRc, 8000) && reRc == 0) {
                std::smatch rm;
                std::regex rxLoc(R"(Windows RE location:\s*(\\\\[^\r\n]+))", std::regex::icase);
                if (std::regex_search(reOut, rm, rxLoc) && rm.size() >= 2) {
                    std::string loc = rm[1].str();
                    while (!loc.empty() && (loc.back() == ' ' || loc.back() == '\r')) loc.pop_back();
                    srcWinReWim = std::filesystem::path(Utf8ToWide(loc)) / L"Winre.wim";
                }
            }

            bool winrePrepared = false;
            if (!srcWinReWim.empty() && std::filesystem::exists(srcWinReWim) && !dism.empty() && std::filesystem::exists(dism)) {
                std::filesystem::path repairDir = L"C:\\ProgramData\\AntiRAT\\BootRepair";
                HardenDirectoryAdminOnly(repairDir);
                std::filesystem::path wimCopy = repairDir / L"antirat_winre.wim";
                std::filesystem::path mntDir = repairDir / L"mnt";
                std::error_code ec;
                std::filesystem::remove_all(mntDir, ec);
                HardenDirectoryAdminOnly(mntDir);

                if (CopyFileExW(srcWinReWim.c_str(), wimCopy.c_str(), nullptr, nullptr, nullptr, 0)) {
                    std::string mOut;
                    DWORD mRc = 1;
                    std::wstring mArgs = L"/Mount-Wim /WimFile:\"" + wimCopy.wstring() + L"\" /index:1 /MountDir:\"" + mntDir.wstring() + L"\"";
                    if (RunSystem32CmdCapture(dism, mArgs, mOut, mRc, 60000) && mRc == 0) {
                        std::filesystem::path mWinload = mntDir / L"Windows" / L"System32" / L"winload.efi";
                        std::filesystem::path mNtos = mntDir / L"Windows" / L"System32" / L"ntoskrnl.exe";
                        std::filesystem::path mPeshl = mntDir / L"Windows" / L"System32" / L"winpeshl.exe";
                        bool wimClean = (!std::filesystem::exists(mWinload) || VerifyFileTrust(mWinload.wstring()) == TrustStatus::TRUSTED_MICROSOFT) &&
                                        std::filesystem::exists(mNtos) && VerifyFileTrust(mNtos.wstring()) == TrustStatus::TRUSTED_MICROSOFT &&
                                        std::filesystem::exists(mPeshl) && VerifyFileTrust(mPeshl.wstring()) == TrustStatus::TRUSTED_MICROSOFT;
                        if (wimClean && yara) {
                            for (const auto& sc : {mntDir / L"Windows" / L"System32" / L"startnet.cmd",
                                                   mntDir / L"Windows" / L"System32" / L"winpeshl.ini"}) {
                                if (std::filesystem::exists(sc) && !yara->ScanFile(sc, 4).empty()) {
                                    wimClean = false;
                                    break;
                                }
                            }
                        }

                        if (wimClean) {
                            std::ostringstream cmdBody;
                            cmdBody << "@echo off\r\n"
                                    << "bcdboot C:\\Windows /f ALL >nul 2>&1\r\n"
                                    << "bootrec /fixmbr >nul 2>&1\r\n";
                            bool loadedOfflineSys = false;
                            bool needOfflineSoft = false;
                            for (const auto& f : findings) {
                                if (f.category == Category::BOOTKIT_INTEGRITY) {
                                    if (!f.service_name.empty() && IsSafeBatchToken(f.service_name, true)) {
                                        if (!loadedOfflineSys) {
                                            cmdBody << "reg load HKLM\\AR_OFFLINE C:\\Windows\\System32\\config\\SYSTEM >nul 2>&1\r\n";
                                            loadedOfflineSys = true;
                                        }
                                        cmdBody << "reg add \"HKLM\\AR_OFFLINE\\ControlSet001\\Services\\" << WideToUtf8(f.service_name)
                                                << "\" /v Start /t REG_DWORD /d 4 /f >nul 2>&1\r\n";
                                    }
                                    if (!f.file_path.empty() && IsSafeBatchToken(f.file_path, false)) {
                                        cmdBody << "del /f /q \"" << WideToUtf8(f.file_path) << "\" >nul 2>&1\r\n";
                                    }
                                } else if (f.category == Category::WINLOCKER_THREAT ||
                                           f.category == Category::SYSTEM_POLICY_SABOTAGE ||
                                           f.category == Category::REGISTRY_PERSIST) {
                                    needOfflineSoft = true;
                                    if (!f.file_path.empty() && IsSafeBatchToken(f.file_path, false)) {
                                        cmdBody << "del /f /q \"" << WideToUtf8(f.file_path) << "\" >nul 2>&1\r\n";
                                    }
                                }
                            }
                            if (loadedOfflineSys) {
                                cmdBody << "reg unload HKLM\\AR_OFFLINE >nul 2>&1\r\n";
                            }
                            if (needOfflineSoft) {
                                std::string regWinlogon = XOR_A("HKLM\\AR_SOFT\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon");
                                std::string regPolSys = XOR_A("HKLM\\AR_SOFT\\Microsoft\\Windows\\CurrentVersion\\Policies\\System");
                                cmdBody << "reg load HKLM\\AR_SOFT C:\\Windows\\System32\\config\\SOFTWARE >nul 2>&1\r\n"
                                        << "reg add \"" << regWinlogon << "\" /v Shell /t REG_SZ /d \"explorer.exe\" /f >nul 2>&1\r\n"
                                        << "reg add \"" << regWinlogon << "\" /v Userinit /t REG_SZ /d \"C:\\Windows\\system32\\userinit.exe,\" /f >nul 2>&1\r\n"
                                        << "reg delete \"" << regPolSys << "\" /v " << XOR_A("DisableTaskMgr") << " /f >nul 2>&1\r\n"
                                        << "reg delete \"" << regPolSys << "\" /v " << XOR_A("DisableRegistryTools") << " /f >nul 2>&1\r\n"
                                        << "reg unload HKLM\\AR_SOFT >nul 2>&1\r\n";
                            }
                            cmdBody << "wpeutil reboot\r\n";

                            std::string iniBody = "[LaunchApps]\r\n%SYSTEMROOT%\\System32\\cmd.exe, /c %SYSTEMROOT%\\System32\\antirat_repair.cmd\r\n";
                            bool w1 = WriteProtectedFileNoSymlink(mntDir / L"Windows" / L"System32" / L"antirat_repair.cmd", cmdBody.str());
                            bool w2 = WriteProtectedFileNoSymlink(mntDir / L"Windows" / L"System32" / L"winpeshl.ini", iniBody);

                            std::string uOut;
                            DWORD uRc = 1;
                            RunSystem32CmdCapture(dism, L"/Unmount-Wim /MountDir:\"" + mntDir.wstring() + L"\" /" + (w1 && w2 ? L"Commit" : L"Discard"), uOut, uRc, 60000);
                            std::filesystem::remove_all(mntDir, ec);

                            if (w1 && w2 && uRc == 0) {
                                std::wstring espRoot = FindEspVolumeRoot();
                                std::filesystem::path winBootMgfw = FindVerifiedMicrosoftBootmgfw();
                                std::filesystem::path bootSdiSrc = FindVerifiedBootSdi();
                                if (PrepareUefiBootNextRescue(espRoot, winBootMgfw, bootSdiSrc, out_logs)) {
                                    winrePrepared = true;
                                    anyOk = true;
                                }

                                std::string cOut;
                                DWORD cRc = 1;
                                if (RunSystem32CmdCapture(bcdedit, L"/create /d \"AntiRAT WinRE Repair\" /application osloader", cOut, cRc, 8000) && cRc == 0) {
                                    std::smatch gm;
                                    std::regex grx(R"((\{[0-9a-fA-F-]{32,40}\}))");
                                    if (std::regex_search(cOut, gm, grx) && gm.size() >= 2) {
                                        std::wstring newGuid = Utf8ToWide(gm[1].str());
                                        std::wstring rOpt = L"{ramdiskoptions}";
                                        std::string roOut;
                                        DWORD roRc = 1;
                                        if (RunSystem32CmdCapture(bcdedit, L"/enum {ramdiskoptions}", roOut, roRc, 8000) && roRc == 0) {
                                            std::wstring devSpec = L"ramdisk=[C:]\\ProgramData\\AntiRAT\\BootRepair\\antirat_winre.wim," + rOpt;
                                            RunSystem32CmdCapture(bcdedit, L"/set " + newGuid + L" device " + devSpec, roOut, roRc, 8000);
                                            RunSystem32CmdCapture(bcdedit, L"/set " + newGuid + L" osdevice " + devSpec, roOut, roRc, 8000);
                                            RunSystem32CmdCapture(bcdedit, L"/set " + newGuid + L" path \\windows\\system32\\winload.efi", roOut, roRc, 8000);
                                            RunSystem32CmdCapture(bcdedit, L"/set " + newGuid + L" systemroot \\windows", roOut, roRc, 8000);
                                            RunSystem32CmdCapture(bcdedit, L"/set " + newGuid + L" winpe yes", roOut, roRc, 8000);
                                            RunSystem32CmdCapture(bcdedit, L"/set " + newGuid + L" detecthal yes", roOut, roRc, 8000);
                                            if (RunSystem32CmdCapture(bcdedit, L"/bootsequence " + newGuid, roOut, roRc, 8000) && roRc == 0) {
                                                out_logs.push_back("[+] Подготовлен автоматический одноразовый вход в чистую копию WinRE (" + gm[1].str() + ")");
                                                winrePrepared = true;
                                                anyOk = true;
                                            }
                                        }
                                    }
                                }
                            }
                        } else {
                            std::string uOut;
                            DWORD uRc = 1;
                            RunSystem32CmdCapture(dism, L"/Unmount-Wim /MountDir:\"" + mntDir.wstring() + L"\" /Discard", uOut, uRc, 60000);
                            std::filesystem::remove_all(mntDir, ec);
                            std::filesystem::remove(wimCopy, ec);
                            out_logs.push_back("[-] Локальный Winre.wim не прошёл проверку подписи/YARA — загрузка через него отменена.");
                        }
                    }
                }
            }
            if (!winrePrepared) {
                out_logs.push_back("[*] Офлайн-очистка переведена на базовый ранний проход при загрузке (без WinRE-копии).");
            }
        }
    }

    if (trigger_reboot && anyOk) {
        EnableShutdownPrivilege();
        if (InitiateSystemShutdownExW(nullptr, const_cast<LPWSTR>(L"AntiRAT Bootkit Remediation Reboot"),
                                      5, FALSE, TRUE, SHTDN_REASON_MAJOR_SYSTEM | SHTDN_REASON_MINOR_SECURITYFIX)) {
            out_logs.push_back("[+] Перезагрузка Windows инициирована (5 сек)");
        } else {
            out_logs.push_back("[-] Не удалось автоматически инициировать перезагрузку — перезагрузите ПК вручную.");
        }
    }
    return anyOk;
}

}
