#include "common.hpp"
#include <winhttp.h>
#include <shlwapi.h>
#include <algorithm>
#include <array>
#include <cstring>
#include <cwctype>
#include <fstream>
#include <iomanip>
#include <sstream>

namespace antirat {

std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int sz = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    if (sz <= 0) return {};
    std::string out(sz, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), out.data(), sz, nullptr, nullptr);
    return out;
}

std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return {};
    int sz = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    if (sz <= 0) return {};
    std::wstring out(sz, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), out.data(), sz);
    return out;
}

std::wstring ToLowerW(std::wstring s) {
    std::transform(s.begin(), s.end(), s.begin(), [](wchar_t c) { return (wchar_t)std::towlower(c); });
    return s;
}

std::string ToLowerA(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return (char)std::tolower(c); });
    return s;
}

bool EnableDebugPrivilege() {
    HANDLE hToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken)) {
        return false;
    }
    TOKEN_PRIVILEGES tp{};
    LUID luid{};
    if (!LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &luid)) {
        CloseHandle(hToken);
        return false;
    }
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    BOOL ok = AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(tp), nullptr, nullptr);
    DWORD err = GetLastError();
    CloseHandle(hToken);
    return ok && (err == ERROR_SUCCESS);
}

bool IsProcessElevated() {
    HANDLE hToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken)) return false;
    TOKEN_ELEVATION elev{};
    DWORD cb = sizeof(elev);
    BOOL ok = GetTokenInformation(hToken, TokenElevation, &elev, sizeof(elev), &cb);
    CloseHandle(hToken);
    return ok && elev.TokenIsElevated != 0;
}

std::wstring ExpandEnvW(const std::wstring& input) {
    if (input.empty() || input.size() > 8192) return input;
    DWORD needed = ExpandEnvironmentStringsW(input.c_str(), nullptr, 0);
    if (needed == 0 || needed > 32768) return input;
    std::wstring out(needed, L'\0');
    DWORD written = ExpandEnvironmentStringsW(input.c_str(), out.data(), needed);
    if (written == 0 || written > needed) return input;
    while (!out.empty() && out.back() == L'\0') out.pop_back();
    return out;
}

std::wstring ExtractExecutableFromCommandW(const std::wstring& cmd) {
    std::wstring s = ExpandEnvW(cmd);
    size_t first = s.find_first_not_of(L" \t\r\n");
    if (first == std::wstring::npos) return {};
    s = s.substr(first);

    if (s[0] == L'"') {
        size_t endq = s.find(L'"', 1);
        if (endq != std::wstring::npos) {
            return s.substr(1, endq - 1);
        }
    }

    std::wstring low = ToLowerW(s);
    for (const wchar_t* ext : {L".exe", L".scr", L".com", L".bat", L".cmd", L".vbs", L".ps1", L".hta", L".dll"}) {
        size_t pos = low.find(ext);
        if (pos != std::wstring::npos) {
            size_t end_pos = pos + wcslen(ext);
            if (end_pos == s.size() || s[end_pos] == L' ' || s[end_pos] == L'\t' || s[end_pos] == L',' || s[end_pos] == L'"') {
                return s.substr(0, end_pos);
            }
        }
    }

    size_t sp = s.find_first_of(L" \t");
    return (sp == std::wstring::npos) ? s : s.substr(0, sp);
}

bool IsLegitWindowsSystemPath(const std::wstring& path) {
    std::wstring low = ToLowerW(path);
    return low.rfind(L"c:\\windows\\system32\\", 0) == 0 ||
           low.rfind(L"c:\\windows\\syswow64\\", 0) == 0 ||
           low.rfind(L"c:\\windows\\winsxs\\", 0) == 0 ||
           low == L"c:\\windows\\explorer.exe";
}

bool IsUserWritableSuspiciousPath(const std::wstring& path) {
    std::wstring low = ToLowerW(path);
    static const std::vector<std::wstring> markers = {
        L"\\appdata\\local\\temp\\",
        L"\\appdata\\local\\microsoft\\windows\\explorer\\",
        L"\\appdata\\local\\microsoft\\windows\\",
        L"\\appdata\\local\\discord\\",
        L"\\appdata\\local\\web\\",
        L"\\appdata\\local\\svchost\\",
        L"\\appdata\\roaming\\",
        L"\\users\\public\\",
        L"c:\\programdata\\microsoft\\runtimebroker\\",
        L"c:\\programdata\\",
        L"c:\\temp\\",
        L"c:\\windows\\temp\\",
        L"c:\\windows\\xdwd",
        L"\\downloads\\",
        L"\\desktop\\",
        L"\\documents\\"
    };
    for (const auto& m : markers) {
        if (low.find(m) != std::wstring::npos) {
            if (low.find(L"c:\\programdata\\microsoft\\windows defender\\") == 0) return false;
            if (low.find(L"c:\\programdata\\package cache\\") == 0) return false;
            return true;
        }
    }
    return false;
}

bool IsOwnExecutableFile(const std::filesystem::path& path) {
    static const std::wstring selfPathLow = []() {
        wchar_t buf[MAX_PATH * 2]{};
        GetModuleFileNameW(nullptr, buf, MAX_PATH * 2);
        return ToLowerW(std::wstring(buf));
    }();
    static const uintmax_t selfSize = []() -> uintmax_t {
        std::error_code ec;
        return std::filesystem::file_size(std::filesystem::path(selfPathLow), ec);
    }();
    static const std::string selfHash = Sha256File(std::filesystem::path(selfPathLow));

    if (ToLowerW(path.wstring()) == selfPathLow) return true;
    std::error_code ec;
    auto sz = std::filesystem::file_size(path, ec);
    if (ec || sz != selfSize || selfHash.empty()) return false;
    return Sha256File(path) == selfHash;
}

namespace {
constexpr std::array<uint32_t, 64> K256 = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};
inline uint32_t rotr(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }

struct Sha256Ctx {
    uint32_t state[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    };
    uint64_t bitlen = 0;
    uint8_t buf[64]{};
    size_t buflen = 0;

    void transform(const uint8_t block[64]) {
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = ((uint32_t)block[i * 4] << 24) | ((uint32_t)block[i * 4 + 1] << 16) |
                   ((uint32_t)block[i * 4 + 2] << 8) | (uint32_t)block[i * 4 + 3];
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
        uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = h + S1 + ch + K256[i] + w[i];
            uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            h = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        state[0] += a; state[1] += b; state[2] += c; state[3] += d;
        state[4] += e; state[5] += f; state[6] += g; state[7] += h;
    }

    void update(const uint8_t* data, size_t len) {
        for (size_t i = 0; i < len; ++i) {
            buf[buflen++] = data[i];
            if (buflen == 64) {
                transform(buf);
                bitlen += 512;
                buflen = 0;
            }
        }
    }

    std::string final_hex() {
        bitlen += buflen * 8;
        buf[buflen++] = 0x80;
        if (buflen > 56) {
            while (buflen < 64) buf[buflen++] = 0;
            transform(buf);
            buflen = 0;
        }
        while (buflen < 56) buf[buflen++] = 0;
        for (int i = 7; i >= 0; --i) {
            buf[buflen++] = (uint8_t)((bitlen >> (i * 8)) & 0xFF);
        }
        transform(buf);
        std::ostringstream oss;
        oss << std::hex << std::setfill('0');
        for (int i = 0; i < 8; ++i) oss << std::setw(8) << state[i];
        return oss.str();
    }
};
}

std::string Sha256Bytes(const uint8_t* data, size_t len) {
    Sha256Ctx ctx;
    ctx.update(data, len);
    return ctx.final_hex();
}

std::string Sha256File(const std::filesystem::path& p) {
    std::ifstream f(p, std::ios::binary);
    if (!f) return {};
    Sha256Ctx ctx;
    std::vector<uint8_t> buf(65536);
    while (f) {
        f.read(reinterpret_cast<char*>(buf.data()), buf.size());
        std::streamsize got = f.gcount();
        if (got > 0) ctx.update(buf.data(), (size_t)got);
    }
    return ctx.final_hex();
}

bool HttpDownloadToFile(const std::wstring& url, const std::filesystem::path& dest) {
    URL_COMPONENTS uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256]{};
    wchar_t path[2048]{};
    uc.lpszHostName = host;
    uc.dwHostNameLength = 256;
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = 2048;

    if (!WinHttpCrackUrl(url.c_str(), (DWORD)url.size(), 0, &uc)) return false;
    if (uc.nScheme != INTERNET_SCHEME_HTTPS) return false;

    HINTERNET hSession = WinHttpOpen(L"AntiRAT/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                     WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) return false;
    WinHttpSetTimeouts(hSession, 5000, 7000, 10000, 15000);

    HINTERNET hConnect = WinHttpConnect(hSession, host, uc.nPort, 0);
    if (!hConnect) {
        WinHttpCloseHandle(hSession);
        return false;
    }

    HINTERNET hReq = WinHttpOpenRequest(hConnect, L"GET", path, nullptr, WINHTTP_NO_REFERER,
                                        WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
    if (!hReq) {
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return false;
    }

    bool success = false;
    constexpr size_t kMaxDownloadBytes = 16 * 1024 * 1024;
    if (WinHttpSendRequest(hReq, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
        WinHttpReceiveResponse(hReq, nullptr)) {
        DWORD status = 0, sz = sizeof(status);
        WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &status, &sz, WINHTTP_NO_HEADER_INDEX);
        if (status == 200) {
            std::filesystem::create_directories(dest.parent_path());
            std::ofstream out(dest, std::ios::binary);
            if (out) {
                size_t totalWritten = 0;
                DWORD avail = 0;
                bool overflowed = false;
                while (WinHttpQueryDataAvailable(hReq, &avail) && avail > 0) {
                    if (totalWritten + avail > kMaxDownloadBytes) {
                        overflowed = true;
                        break;
                    }
                    std::vector<char> buf(avail);
                    DWORD read = 0;
                    if (WinHttpReadData(hReq, buf.data(), avail, &read) && read > 0) {
                        out.write(buf.data(), read);
                        totalWritten += read;
                    } else {
                        break;
                    }
                }
                out.close();
                if (overflowed) {
                    std::error_code ec;
                    std::filesystem::remove(dest, ec);
                } else {
                    success = true;
                }
            }
        }
    }

    WinHttpCloseHandle(hReq);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
    return success;
}

std::string JsonEscape(const std::string& s) {
    std::ostringstream o;
    for (unsigned char c : s) {
        switch (c) {
            case '"':  o << "\\\""; break;
            case '\\': o << "\\\\"; break;
            case '\b': o << "\\b"; break;
            case '\f': o << "\\f"; break;
            case '\n': o << "\\n"; break;
            case '\r': o << "\\r"; break;
            case '\t': o << "\\t"; break;
            default:
                if (c < 0x20) {
                    o << "\\u00" << std::hex << std::setw(2) << std::setfill('0') << (int)c << std::dec;
                } else {
                    o << c;
                }
        }
    }
    return o.str();
}

std::wstring ParseLnkTargetStatic(const std::filesystem::path& lnk_path) {
    std::ifstream in(lnk_path, std::ios::binary | std::ios::ate);
    if (!in) return {};
    std::streamsize sz = in.tellg();
    if (sz < 0x4C || sz > 2 * 1024 * 1024) return {};
    in.seekg(0, std::ios::beg);
    std::vector<uint8_t> buf((size_t)sz);
    if (!in.read(reinterpret_cast<char*>(buf.data()), sz)) return {};

    uint32_t lnkMagic = 0;
    std::memcpy(&lnkMagic, buf.data(), sizeof(lnkMagic));
    if (lnkMagic != 0x0000004Cu) return {};

    std::wstring combined;
    std::string curA;
    for (size_t i = 0x4C; i < buf.size(); ++i) {
        uint8_t b = buf[i];
        if (b >= 0x20 && b < 0x7F) {
            curA.push_back((char)b);
        } else {
            if (curA.size() >= 5) {
                combined += Utf8ToWide(curA) + L" ";
            }
            curA.clear();
        }
    }
    if (curA.size() >= 5) combined += Utf8ToWide(curA) + L" ";

    std::wstring curW;
    for (size_t i = 0x4C; i + 1 < buf.size(); i += 2) {
        wchar_t wc = static_cast<wchar_t>(buf[i] | (buf[i + 1] << 8));
        if (wc >= 0x20 && wc < 0x0500) {
            curW.push_back(wc);
        } else {
            if (curW.size() >= 5) {
                combined += curW + L" ";
            }
            curW.clear();
        }
    }
    if (curW.size() >= 5) combined += curW;
    return combined;
}

bool UnhookLocalNtdll() {
    HMODULE hLocal = GetModuleHandleW(L"ntdll.dll");
    if (!hLocal) return false;

    struct UString {
        USHORT Length;
        USHORT MaximumLength;
        PWSTR Buffer;
    };
    struct ObjAttr {
        ULONG Length;
        HANDLE RootDirectory;
        UString* ObjectName;
        ULONG Attributes;
        PVOID SecurityDescriptor;
        PVOID SecurityQualityOfService;
    };

    using FnNtOpenSection = LONG(NTAPI*)(PHANDLE, ACCESS_MASK, ObjAttr*);
    using FnNtMapViewOfSection = LONG(NTAPI*)(HANDLE, HANDLE, PVOID*, ULONG_PTR, SIZE_T, PLARGE_INTEGER, PSIZE_T, DWORD, ULONG, ULONG);
    using FnNtUnmapViewOfSection = LONG(NTAPI*)(HANDLE, PVOID);

    auto pOpenSec = reinterpret_cast<FnNtOpenSection>(reinterpret_cast<void*>(GetProcAddress(hLocal, "NtOpenSection")));
    auto pMapSec = reinterpret_cast<FnNtMapViewOfSection>(reinterpret_cast<void*>(GetProcAddress(hLocal, "NtMapViewOfSection")));
    auto pUnmapSec = reinterpret_cast<FnNtUnmapViewOfSection>(reinterpret_cast<void*>(GetProcAddress(hLocal, "NtUnmapViewOfSection")));
    if (!pOpenSec || !pMapSec || !pUnmapSec) return false;

    wchar_t secNameBuf[] = L"\\KnownDlls\\ntdll.dll";
    UString us{};
    us.Buffer = secNameBuf;
    us.Length = static_cast<USHORT>((wcslen(secNameBuf)) * sizeof(wchar_t));
    us.MaximumLength = us.Length + sizeof(wchar_t);

    ObjAttr oa{};
    oa.Length = sizeof(oa);
    oa.ObjectName = &us;
    oa.Attributes = 0x00000040L;

    HANDLE hSection = nullptr;
    if (pOpenSec(&hSection, SECTION_MAP_READ, &oa) != 0 || !hSection) return false;

    PVOID cleanBase = nullptr;
    SIZE_T viewSize = 0;
    if (pMapSec(hSection, GetCurrentProcess(), &cleanBase, 0, 0, nullptr, &viewSize, 1, 0, PAGE_READONLY) != 0 || !cleanBase) {
        CloseHandle(hSection);
        return false;
    }

    bool restored = false;
    const auto* localBytes = reinterpret_cast<const uint8_t*>(hLocal);
    const auto* cleanBytes = reinterpret_cast<const uint8_t*>(cleanBase);

    const auto* dosLocal = reinterpret_cast<const IMAGE_DOS_HEADER*>(localBytes);
    const auto* dosClean = reinterpret_cast<const IMAGE_DOS_HEADER*>(cleanBytes);
    if (dosLocal->e_magic == IMAGE_DOS_SIGNATURE && dosClean->e_magic == IMAGE_DOS_SIGNATURE &&
        dosLocal->e_lfanew == dosClean->e_lfanew && dosLocal->e_lfanew > 0 && dosLocal->e_lfanew < 0x400) {
        const auto* ntLocal = reinterpret_cast<const IMAGE_NT_HEADERS*>(localBytes + dosLocal->e_lfanew);
        const auto* ntClean = reinterpret_cast<const IMAGE_NT_HEADERS*>(cleanBytes + dosClean->e_lfanew);
        if (ntLocal->Signature == IMAGE_NT_SIGNATURE && ntClean->Signature == IMAGE_NT_SIGNATURE &&
            ntLocal->FileHeader.NumberOfSections == ntClean->FileHeader.NumberOfSections) {
            const auto* secHdr = IMAGE_FIRST_SECTION(ntClean);
            for (WORD i = 0; i < ntClean->FileHeader.NumberOfSections; ++i) {
                if (std::memcmp(secHdr[i].Name, ".text", 5) == 0 && (secHdr[i].Characteristics & IMAGE_SCN_CNT_CODE)) {
                    size_t rva = secHdr[i].VirtualAddress;
                    size_t sz = std::min<size_t>(secHdr[i].Misc.VirtualSize, secHdr[i].SizeOfRawData);
                    if (sz > 0 && (viewSize == 0 || rva + sz <= viewSize)) {
                        auto* dst = const_cast<uint8_t*>(localBytes + rva);
                        const uint8_t* src = cleanBytes + rva;
                        if (std::memcmp(dst, src, sz) != 0) {
                            DWORD oldProt = 0;
                            if (VirtualProtect(dst, sz, PAGE_EXECUTE_READWRITE, &oldProt)) {
                                std::memcpy(dst, src, sz);
                                DWORD dummy = 0;
                                VirtualProtect(dst, sz, oldProt, &dummy);
                                FlushInstructionCache(GetCurrentProcess(), dst, sz);
                                restored = true;
                            }
                        }
                    }
                    break;
                }
            }
        }
    }

    pUnmapSec(GetCurrentProcess(), cleanBase);
    CloseHandle(hSection);
    return restored;
}

}
