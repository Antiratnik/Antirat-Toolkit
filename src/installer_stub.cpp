#include <windows.h>
#include <aclapi.h>
#include <shellapi.h>
#include <bcrypt.h>
#include <compressapi.h>
#include <dwmapi.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <tlhelp32.h>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#ifndef DWMWA_USE_IMMERSIVE_DARK_MODE
#define DWMWA_USE_IMMERSIVE_DARK_MODE 20
#endif

namespace {

constexpr UINT WM_SETUP_PROGRESS = WM_APP + 10;
constexpr UINT WM_SETUP_DONE = WM_APP + 11;

constexpr int IDC_PATH_EDIT = 101;
constexpr int IDC_BROWSE_BTN = 102;
constexpr int IDC_CB_DESKTOP = 103;
constexpr int IDC_CB_STARTMENU = 104;
constexpr int IDC_CB_LAUNCH = 105;
constexpr int IDC_INSTALL_BTN = 106;
constexpr int IDC_CANCEL_BTN = 107;

#pragma pack(push, 1)
struct SetupTrailer {
    uint64_t payload_offset;
    uint64_t compressed_size;
    uint64_t uncompressed_size;
    uint8_t sha256[32];
    char magic[8];
};
#pragma pack(pop)

struct UiState {
    HWND hwnd = nullptr;
    HWND hEditPath = nullptr;
    HWND hBtnBrowse = nullptr;
    HWND hBtnInstall = nullptr;
    HWND hBtnCancel = nullptr;
    HFONT hFontTitle = nullptr;
    HFONT hFontSub = nullptr;
    HFONT hFontBody = nullptr;
    HFONT hFontBold = nullptr;
    HBRUSH hBgBrush = nullptr;
    HBRUSH hCardBrush = nullptr;
    HICON hLogo = nullptr;

    bool optDesktop = true;
    bool optStartMenu = true;
    bool optLaunch = true;
    bool installing = false;
    bool finished = false;
    int progressPct = 0;

    std::mutex statusMtx;
    std::wstring statusText = L"Готов к установке";
    std::filesystem::path mainLauncherPath;
};

UiState g_ui;

std::wstring Utf8ToWideLocal(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring w(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

bool ComputeSha256(const uint8_t* data, size_t len, uint8_t outHash[32]) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    bool ok = false;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0) {
        if (BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0) == 0) {
            if (BCryptHashData(hHash, const_cast<PUCHAR>(data), static_cast<ULONG>(len), 0) == 0 &&
                BCryptFinishHash(hHash, outHash, 32, 0) == 0) {
                ok = true;
            }
            BCryptDestroyHash(hHash);
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    return ok;
}

std::wstring DefaultInstallDirectory() {
    wchar_t localApp[MAX_PATH]{};
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_LOCAL_APPDATA, nullptr, 0, localApp))) {
        return (std::filesystem::path(localApp) / L"Programs" / L"AntiRAT").wstring();
    }
    return L"C:\\AntiRAT";
}

bool CreateShortcutLink(const std::filesystem::path& lnkPath,
                        const std::filesystem::path& targetExe,
                        const std::filesystem::path& workDir,
                        const std::filesystem::path& iconPath) {
    IShellLinkW* psl = nullptr;
    HRESULT hr = CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_IShellLinkW, reinterpret_cast<void**>(&psl));
    if (FAILED(hr) || !psl) return false;

    psl->SetPath(targetExe.c_str());
    psl->SetWorkingDirectory(workDir.c_str());
    psl->SetDescription(L"AntiRAT — Защита от троянов удалённого доступа");
    if (std::filesystem::exists(iconPath)) {
        psl->SetIconLocation(iconPath.c_str(), 0);
    }

    IPersistFile* ppf = nullptr;
    bool saved = false;
    if (SUCCEEDED(psl->QueryInterface(IID_IPersistFile, reinterpret_cast<void**>(&ppf))) && ppf) {
        std::error_code ec;
        std::filesystem::create_directories(lnkPath.parent_path(), ec);
        saved = SUCCEEDED(ppf->Save(lnkPath.c_str(), TRUE));
        ppf->Release();
    }
    psl->Release();
    return saved;
}

void RegisterUninstallEntry(const std::filesystem::path& installDir, uint64_t totalBytes) {
    HKEY hKey = nullptr;
    if (RegCreateKeyExW(
            HKEY_CURRENT_USER,
            L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\AntiRAT",
            0,
            nullptr,
            0,
            KEY_WRITE,
            nullptr,
            &hKey,
            nullptr) != ERROR_SUCCESS) {
        return;
    }

    auto setStr = [&](const wchar_t* name, const std::wstring& val) {
        RegSetValueExW(hKey, name, 0, REG_SZ, reinterpret_cast<const BYTE*>(val.c_str()),
                       static_cast<DWORD>((val.size() + 1) * sizeof(wchar_t)));
    };
    auto setDword = [&](const wchar_t* name, DWORD val) {
        RegSetValueExW(hKey, name, 0, REG_DWORD, reinterpret_cast<const BYTE*>(&val), sizeof(DWORD));
    };

    std::wstring uninstCmd = L"\"" + (installDir / L"Uninstall.exe").wstring() + L"\"";
    std::wstring iconFile = (installDir / L"antirat_gui.exe").wstring();

    setStr(L"DisplayName", L"AntiRAT");
    setStr(L"DisplayVersion", L"1.2.0");
    setStr(L"Publisher", L"AntiRAT Toolkit");
    setStr(L"InstallLocation", installDir.wstring());
    setStr(L"DisplayIcon", iconFile);
    setStr(L"UninstallString", uninstCmd);
    setDword(L"NoModify", 1);
    setDword(L"NoRepair", 1);
    setDword(L"EstimatedSize", static_cast<DWORD>(totalBytes / 1024ULL));

    RegCloseKey(hKey);
}

void SetUiStatus(const std::wstring& msg, int pct) {
    {
        std::lock_guard<std::mutex> lk(g_ui.statusMtx);
        g_ui.statusText = msg;
        g_ui.progressPct = pct;
    }
    if (g_ui.hwnd) {
        PostMessageW(g_ui.hwnd, WM_SETUP_PROGRESS, static_cast<WPARAM>(pct), 0);
    }
}

void CloseExistingInstancesInDir(const std::wstring& lowerDirPrefix) {
    if (lowerDirPrefix.size() < 6) return;
    HANDLE hTok = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hTok)) {
        TOKEN_PRIVILEGES tp{};
        if (LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &tp.Privileges[0].Luid)) {
            tp.PrivilegeCount = 1;
            tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            AdjustTokenPrivileges(hTok, FALSE, &tp, sizeof(tp), nullptr, nullptr);
        }
        CloseHandle(hTok);
    }
    DWORD selfPid = GetCurrentProcessId();
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return;

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID == 0 || pe.th32ProcessID == 4 || pe.th32ProcessID == selfPid) continue;
            HANDLE hq = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
            if (!hq) continue;
            wchar_t pbuf[MAX_PATH * 2]{};
            DWORD sz = MAX_PATH * 2;
            bool match = false;
            if (QueryFullProcessImageNameW(hq, 0, pbuf, &sz)) {
                std::wstring full(pbuf, sz);
                for (auto& c : full) c = static_cast<wchar_t>(towlower(c));
                match = (full.rfind(lowerDirPrefix, 0) == 0);
            }
            CloseHandle(hq);
            if (match) {
                HANDLE hp = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pe.th32ProcessID);
                if (hp) {
                    TerminateProcess(hp, 0);
                    WaitForSingleObject(hp, 2500);
                    CloseHandle(hp);
                }
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
}

void EnableSetupPrivileges() {
    HANDLE hTok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hTok)) return;
    for (const wchar_t* priv : {L"SeTakeOwnershipPrivilege", L"SeRestorePrivilege", L"SeBackupPrivilege"}) {
        TOKEN_PRIVILEGES tp{};
        if (LookupPrivilegeValueW(nullptr, priv, &tp.Privileges[0].Luid)) {
            tp.PrivilegeCount = 1;
            tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            AdjustTokenPrivileges(hTok, FALSE, &tp, sizeof(tp), nullptr, nullptr);
        }
    }
    CloseHandle(hTok);
}

bool IsSetupElevated() {
    HANDLE hTok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hTok)) return false;
    TOKEN_ELEVATION te{};
    DWORD sz = sizeof(te);
    bool ok = GetTokenInformation(hTok, TokenElevation, &te, sz, &sz) != FALSE && te.TokenIsElevated != 0;
    CloseHandle(hTok);
    return ok;
}

bool IsPathReparsePointSetup(const std::filesystem::path& p) {
    DWORD attrs = GetFileAttributesW(p.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

void UnlockInstallTreeForSetup(const std::filesystem::path& rootDir) {
    if (!IsSetupElevated() || !std::filesystem::exists(rootDir)) return;
    EnableSetupPrivileges();

    SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
    PSID pAdmins = nullptr;
    PSID pSystem = nullptr;
    if (!AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                  DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &pAdmins)) {
        return;
    }
    if (!AllocateAndInitializeSid(&ntAuth, 1, SECURITY_LOCAL_SYSTEM_RID, 0, 0, 0, 0, 0, 0, 0, &pSystem)) {
        FreeSid(pAdmins);
        return;
    }

    auto unlockOne = [&](const std::wstring& p) {
        std::wstring mut = p;
        SetNamedSecurityInfoW(mut.data(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, pAdmins, nullptr, nullptr, nullptr);
        EXPLICIT_ACCESSW ea[2]{};
        DWORD inherit = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;
        ea[0].grfAccessPermissions = GENERIC_ALL;
        ea[0].grfAccessMode = SET_ACCESS;
        ea[0].grfInheritance = inherit;
        ea[0].Trustee.TrusteeForm = TRUSTEE_IS_SID;
        ea[0].Trustee.ptstrName = static_cast<LPWSTR>(pAdmins);
        ea[1].grfAccessPermissions = GENERIC_ALL;
        ea[1].grfAccessMode = SET_ACCESS;
        ea[1].grfInheritance = inherit;
        ea[1].Trustee.TrusteeForm = TRUSTEE_IS_SID;
        ea[1].Trustee.ptstrName = static_cast<LPWSTR>(pSystem);
        PACL pAcl = nullptr;
        if (SetEntriesInAclW(2, ea, nullptr, &pAcl) == ERROR_SUCCESS && pAcl) {
            SetNamedSecurityInfoW(mut.data(), SE_FILE_OBJECT,
                                  DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
                                  nullptr, nullptr, pAcl, nullptr);
            LocalFree(pAcl);
        }
    };

    std::error_code ec;
    unlockOne(rootDir.wstring());
    for (const auto& entry : std::filesystem::recursive_directory_iterator(
             rootDir, std::filesystem::directory_options::skip_permission_denied, ec)) {
        if (!entry.is_symlink(ec)) {
            unlockOne(entry.path().wstring());
        }
    }
    FreeSid(pSystem);
    FreeSid(pAdmins);
}

void LockPathToAdminsAndSystem(const std::filesystem::path& targetPath, bool allowUsersReadExec) {
    if (!IsSetupElevated() || !std::filesystem::exists(targetPath)) return;
    EnableSetupPrivileges();
    SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
    PSID pAdmins = nullptr;
    PSID pSystem = nullptr;
    PSID pUsers = nullptr;
    if (!AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                  DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &pAdmins)) return;
    if (!AllocateAndInitializeSid(&ntAuth, 1, SECURITY_LOCAL_SYSTEM_RID, 0, 0, 0, 0, 0, 0, 0, &pSystem)) {
        FreeSid(pAdmins);
        return;
    }
    if (allowUsersReadExec) {
        AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                 DOMAIN_ALIAS_RID_USERS, 0, 0, 0, 0, 0, 0, &pUsers);
    }

    EXPLICIT_ACCESSW ea[4]{};
    DWORD cnt = 2;
    DWORD inherit = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;

    ea[0].grfAccessPermissions = GENERIC_ALL;
    ea[0].grfAccessMode = SET_ACCESS;
    ea[0].grfInheritance = inherit;
    ea[0].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea[0].Trustee.ptstrName = static_cast<LPWSTR>(pAdmins);

    ea[1].grfAccessPermissions = GENERIC_ALL;
    ea[1].grfAccessMode = SET_ACCESS;
    ea[1].grfInheritance = inherit;
    ea[1].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea[1].Trustee.ptstrName = static_cast<LPWSTR>(pSystem);

    if (pUsers) {
        ea[2].grfAccessPermissions = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA |
                                     FILE_WRITE_ATTRIBUTES | FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER;
        ea[2].grfAccessMode = DENY_ACCESS;
        ea[2].grfInheritance = inherit;
        ea[2].Trustee.TrusteeForm = TRUSTEE_IS_SID;
        ea[2].Trustee.ptstrName = static_cast<LPWSTR>(pUsers);

        ea[3].grfAccessPermissions = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
        ea[3].grfAccessMode = SET_ACCESS;
        ea[3].grfInheritance = inherit;
        ea[3].Trustee.TrusteeForm = TRUSTEE_IS_SID;
        ea[3].Trustee.ptstrName = static_cast<LPWSTR>(pUsers);
        cnt = 4;
    }

    PACL pAcl = nullptr;
    if (SetEntriesInAclW(cnt, ea, nullptr, &pAcl) == ERROR_SUCCESS && pAcl) {
        std::wstring pStr = targetPath.wstring();
        SetNamedSecurityInfoW(const_cast<LPWSTR>(pStr.c_str()), SE_FILE_OBJECT,
                              DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                              nullptr, nullptr, pAcl, nullptr);
        LocalFree(pAcl);
    }

    if (pUsers) FreeSid(pUsers);
    FreeSid(pSystem);
    FreeSid(pAdmins);
}

void LockInstallTreeSystemStrict(const std::filesystem::path& rootDir) {
    if (!IsSetupElevated() || !std::filesystem::exists(rootDir)) return;
    EnableSetupPrivileges();

    SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
    PSID pAdmins = nullptr;
    PSID pSystem = nullptr;
    PSID pUsers = nullptr;
    if (!AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                  DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &pAdmins)) return;
    if (!AllocateAndInitializeSid(&ntAuth, 1, SECURITY_LOCAL_SYSTEM_RID, 0, 0, 0, 0, 0, 0, 0, &pSystem)) {
        FreeSid(pAdmins);
        return;
    }
    if (!AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                  DOMAIN_ALIAS_RID_USERS, 0, 0, 0, 0, 0, 0, &pUsers)) {
        FreeSid(pSystem);
        FreeSid(pAdmins);
        return;
    }

    const DWORD denyMask = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA |
                           FILE_WRITE_ATTRIBUTES | FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER;
    const DWORD inherit = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;

    EXPLICIT_ACCESSW ea[5]{};
    ea[0].grfAccessPermissions = denyMask;
    ea[0].grfAccessMode = DENY_ACCESS;
    ea[0].grfInheritance = inherit;
    ea[0].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea[0].Trustee.ptstrName = static_cast<LPWSTR>(pUsers);

    ea[1].grfAccessPermissions = denyMask;
    ea[1].grfAccessMode = DENY_ACCESS;
    ea[1].grfInheritance = inherit;
    ea[1].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea[1].Trustee.ptstrName = static_cast<LPWSTR>(pAdmins);

    ea[2].grfAccessPermissions = GENERIC_ALL;
    ea[2].grfAccessMode = SET_ACCESS;
    ea[2].grfInheritance = inherit;
    ea[2].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea[2].Trustee.ptstrName = static_cast<LPWSTR>(pSystem);

    ea[3].grfAccessPermissions = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
    ea[3].grfAccessMode = SET_ACCESS;
    ea[3].grfInheritance = inherit;
    ea[3].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea[3].Trustee.ptstrName = static_cast<LPWSTR>(pAdmins);

    ea[4].grfAccessPermissions = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
    ea[4].grfAccessMode = SET_ACCESS;
    ea[4].grfInheritance = inherit;
    ea[4].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea[4].Trustee.ptstrName = static_cast<LPWSTR>(pUsers);

    PACL pAcl = nullptr;
    if (SetEntriesInAclW(5, ea, nullptr, &pAcl) == ERROR_SUCCESS && pAcl) {
        auto applyStrict = [&](const std::wstring& p) {
            std::wstring mut = p;
            SetNamedSecurityInfoW(
                mut.data(), SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                pSystem, nullptr, pAcl, nullptr);
        };

        auto isRuntimeWritableRel = [&](const std::filesystem::path& item) -> bool {
            std::error_code relEc;
            std::wstring rel = std::filesystem::relative(item, rootDir, relEc).wstring();
            for (auto& ch : rel) ch = static_cast<wchar_t>(towlower(ch));
            return rel == L"rules" || rel.rfind(L"rules\\", 0) == 0 ||
                   rel == L"tools" || rel.rfind(L"tools\\", 0) == 0 ||
                   rel == L"quarantine" || rel.rfind(L"quarantine\\", 0) == 0 ||
                   rel == L"settings.json";
        };

        std::error_code ec;
        for (const auto& entry : std::filesystem::recursive_directory_iterator(
                 rootDir, std::filesystem::directory_options::skip_permission_denied, ec)) {
            if (!isRuntimeWritableRel(entry.path()) && !IsPathReparsePointSetup(entry.path())) {
                applyStrict(entry.path().wstring());
            }
        }
        applyStrict(rootDir.wstring());
        LocalFree(pAcl);
    }

    FreeSid(pUsers);
    FreeSid(pSystem);
    FreeSid(pAdmins);
}

bool ExtractEmbeddedPackage(const std::filesystem::path& installDir,
                            bool makeDesktop,
                            bool makeStartMenu,
                            std::wstring& outError) {
    wchar_t selfBuf[MAX_PATH * 2]{};
    GetModuleFileNameW(nullptr, selfBuf, MAX_PATH * 2);
    std::ifstream in(selfBuf, std::ios::binary | std::ios::ate);
    if (!in) {
        outError = L"Не удалось открыть исполняемый файл установщика.";
        return false;
    }

    uint64_t totalFileSize = static_cast<uint64_t>(in.tellg());
    if (totalFileSize <= sizeof(SetupTrailer) + 4096) {
        outError = L"Пакет установки повреждён или не содержит архива данных.";
        return false;
    }

    SetupTrailer tr{};
    in.seekg(static_cast<std::streamoff>(totalFileSize - sizeof(SetupTrailer)), std::ios::beg);
    in.read(reinterpret_cast<char*>(&tr), sizeof(tr));
    if (std::memcmp(tr.magic, "ARINST01", 8) != 0) {
        outError = L"Некорректная сигнатура установочного контейнера.";
        return false;
    }
    if (tr.compressed_size == 0 || tr.compressed_size > 512ULL * 1024 * 1024 ||
        tr.uncompressed_size == 0 || tr.uncompressed_size > 1024ULL * 1024 * 1024 ||
        tr.payload_offset + tr.compressed_size + sizeof(SetupTrailer) > totalFileSize) {
        outError = L"Недопустимые границы архива в контейнере установки.";
        return false;
    }

    SetUiStatus(L"Проверка целостности пакета SHA-256...", 8);
    std::vector<uint8_t> compBuf(static_cast<size_t>(tr.compressed_size));
    in.seekg(static_cast<std::streamoff>(tr.payload_offset), std::ios::beg);
    if (!in.read(reinterpret_cast<char*>(compBuf.data()), static_cast<std::streamsize>(compBuf.size()))) {
        outError = L"Ошибка чтения сжатого архива.";
        return false;
    }
    in.close();

    uint8_t actualSha[32]{};
    if (!ComputeSha256(compBuf.data(), compBuf.size(), actualSha) ||
        std::memcmp(actualSha, tr.sha256, 32) != 0) {
        outError = L"Контрольная сумма SHA-256 пакета не совпала (файл повреждён).";
        return false;
    }

    SetUiStatus(L"Распаковка файлов в памяти (LZMS)...", 22);
    DECOMPRESSOR_HANDLE hDec = nullptr;
    if (!CreateDecompressor(COMPRESS_ALGORITHM_LZMS, nullptr, &hDec)) {
        outError = L"Не удалось инициализировать системный декомпрессор LZMS.";
        return false;
    }

    std::vector<uint8_t> rawBuf(static_cast<size_t>(tr.uncompressed_size));
    SIZE_T decompSz = 0;
    BOOL decOk = Decompress(hDec, compBuf.data(), compBuf.size(), rawBuf.data(), rawBuf.size(), &decompSz);
    CloseDecompressor(hDec);
    compBuf.clear();
    compBuf.shrink_to_fit();

    if (!decOk || decompSz != tr.uncompressed_size) {
        outError = L"Ошибка распаковки сжатого контейнера.";
        return false;
    }

    std::error_code ec;
    std::filesystem::create_directories(installDir, ec);
    if (ec) {
        outError = L"Не удалось создать папку установки. Выберите другую папку или запустите от администратора.";
        return false;
    }
    if (IsPathReparsePointSetup(installDir)) {
        outError = L"Целевая папка является символической ссылкой или junction. Установка в неё заблокирована.";
        return false;
    }
    auto canonBase = std::filesystem::weakly_canonical(installDir, ec);
    std::wstring basePrefix = canonBase.wstring();
    for (auto& c : basePrefix) c = static_cast<wchar_t>(towlower(c));
    if (!basePrefix.empty() && basePrefix.back() != L'\\') basePrefix.push_back(L'\\');
    CloseExistingInstancesInDir(basePrefix);
    UnlockInstallTreeForSetup(canonBase);

    size_t pos = 0;
    if (rawBuf.size() < 4) {
        outError = L"Повреждён заголовок таблицы файлов.";
        return false;
    }
    uint32_t fileCount = 0;
    std::memcpy(&fileCount, rawBuf.data(), 4);
    pos += 4;

    for (uint32_t idx = 0; idx < fileCount; ++idx) {
        if (pos + 4 > rawBuf.size()) {
            outError = L"Неожиданный конец архива при чтении пути.";
            return false;
        }
        uint32_t pathLen = 0;
        std::memcpy(&pathLen, rawBuf.data() + pos, 4);
        pos += 4;
        if (pathLen == 0 || pathLen > 1024 || pos + pathLen + 8 > rawBuf.size()) {
            outError = L"Некорректная запись имени файла в пакете.";
            return false;
        }

        std::string relUtf8(reinterpret_cast<const char*>(rawBuf.data() + pos), pathLen);
        pos += pathLen;

        uint64_t fSize = 0;
        std::memcpy(&fSize, rawBuf.data() + pos, 8);
        pos += 8;
        if (pos + fSize > rawBuf.size()) {
            outError = L"Некорректный размер файла внутри архива.";
            return false;
        }

        std::filesystem::path relPath(Utf8ToWideLocal(relUtf8));
        if (!relPath.is_relative() || relUtf8.find("..") != std::string::npos) {
            outError = L"Заблокирован небезопасный относительный путь в архиве.";
            return false;
        }

        std::filesystem::path outPath = canonBase / relPath;
        auto canonOut = std::filesystem::weakly_canonical(outPath, ec);
        std::wstring outCheck = canonOut.wstring();
        for (auto& c : outCheck) c = static_cast<wchar_t>(towlower(c));
        if (outCheck.rfind(basePrefix, 0) != 0) {
            outError = L"Заблокирована попытка записи за пределы директории установки.";
            return false;
        }

        std::filesystem::create_directories(outPath.parent_path(), ec);
        std::ofstream fout(outPath, std::ios::binary | std::ios::trunc);
        if (!fout) {
            outError = L"Не удалось записать файл: " + relPath.filename().wstring() + L" (возможно, программа уже запущена).";
            return false;
        }
        if (fSize > 0) {
            fout.write(reinterpret_cast<const char*>(rawBuf.data() + pos), static_cast<std::streamsize>(fSize));
        }
        fout.close();
        pos += static_cast<size_t>(fSize);

        int pct = 25 + static_cast<int>((static_cast<uint64_t>(idx + 1) * 68ULL) / std::max<uint32_t>(1u, fileCount));
        if ((idx % 4) == 0 || idx + 1 == fileCount) {
            SetUiStatus(L"Установка: " + relPath.filename().wstring(), pct);
        }
    }

    SetUiStatus(L"Регистрация ярлыков и деинсталлятора...", 96);
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    std::filesystem::path mainExe = canonBase / L"antirat_gui.exe";
    uint8_t rnd[3]{};
    if (BCryptGenRandom(nullptr, rnd, sizeof(rnd), BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0) {
        wchar_t hexName[32]{};
        wsprintfW(hexName, L"ar_ldr_%02x%02x%02x.exe", rnd[0], rnd[1], rnd[2]);
        std::filesystem::path polyExe = canonBase / hexName;
        std::error_code cpEc;
        for (const auto& oldEntry : std::filesystem::directory_iterator(canonBase, cpEc)) {
            if (oldEntry.is_regular_file(cpEc) && oldEntry.path().filename().wstring().rfind(L"ar_ldr_", 0) == 0) {
                std::filesystem::remove(oldEntry.path(), cpEc);
            }
        }
        std::filesystem::copy_file(mainExe, polyExe, std::filesystem::copy_options::overwrite_existing, cpEc);
        if (!cpEc && std::filesystem::exists(polyExe)) {
            mainExe = polyExe;
        }
    }
    g_ui.mainLauncherPath = mainExe;

    wchar_t progDataBuf[MAX_PATH]{};
    std::filesystem::path progDataDir = L"C:\\ProgramData\\AntiRAT";
    if (GetEnvironmentVariableW(L"ProgramData", progDataBuf, MAX_PATH) > 0) {
        progDataDir = std::filesystem::path(progDataBuf) / L"AntiRAT";
    }
    std::filesystem::create_directories(progDataDir, ec);
    LockPathToAdminsAndSystem(progDataDir, false);

    std::filesystem::path quarDir = canonBase / L"quarantine";
    std::filesystem::path toolsDir = canonBase / L"tools";
    std::filesystem::path rulesDir = canonBase / L"rules";
    std::filesystem::path settingsFile = canonBase / L"settings.json";
    std::filesystem::create_directories(quarDir, ec);
    std::filesystem::create_directories(toolsDir, ec);
    std::filesystem::create_directories(rulesDir, ec);
    if (!std::filesystem::exists(settingsFile, ec)) {
        std::ofstream sf(settingsFile, std::ios::binary);
        if (sf) sf << "{}\n";
    }

    LockInstallTreeSystemStrict(canonBase);
    LockPathToAdminsAndSystem(quarDir, false);
    LockPathToAdminsAndSystem(toolsDir, true);
    LockPathToAdminsAndSystem(rulesDir, true);
    LockPathToAdminsAndSystem(settingsFile, true);

    std::filesystem::path shieldDll = canonBase / L"antirat_shield.dll";
    if (std::filesystem::exists(shieldDll)) {
        HMODULE hSh = LoadLibraryW(shieldDll.c_str());
        if (hSh) {
            using FnInstallGuards = void(*)(const wchar_t*);
            auto fn = reinterpret_cast<FnInstallGuards>(reinterpret_cast<void*>(GetProcAddress(hSh, "AntiRatInstallGuards")));
            if (fn) {
                std::wstring fnOnly = mainExe.filename().wstring();
                fn(fnOnly.c_str());
            }
            FreeLibrary(hSh);
        }
    }

    std::filesystem::path icoPath = canonBase / L"assets" / L"antirat.ico";

    wchar_t folder[MAX_PATH]{};
    if (makeDesktop && SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_DESKTOPDIRECTORY, nullptr, 0, folder))) {
        CreateShortcutLink(std::filesystem::path(folder) / L"AntiRAT.lnk", mainExe, canonBase, icoPath);
    }
    if (makeStartMenu && SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_PROGRAMS, nullptr, 0, folder))) {
        CreateShortcutLink(std::filesystem::path(folder) / L"AntiRAT" / L"AntiRAT.lnk", mainExe, canonBase, icoPath);
    }
    RegisterUninstallEntry(canonBase, tr.uncompressed_size);
    CoUninitialize();

    SetUiStatus(L"Установка успешно завершена!", 100);
    return true;
}

void DrawCheckboxRow(HDC hdc, const RECT& rc, bool checked, const wchar_t* label) {
    RECT box{rc.left, rc.top + 2, rc.left + 18, rc.top + 20};
    HBRUSH fillBr = CreateSolidBrush(checked ? RGB(76, 126, 243) : RGB(24, 26, 31));
    HPEN borderPen = CreatePen(PS_SOLID, 1, checked ? RGB(76, 126, 243) : RGB(68, 74, 88));
    HGDIOBJ oldBr = SelectObject(hdc, fillBr);
    HGDIOBJ oldPen = SelectObject(hdc, borderPen);
    RoundRect(hdc, box.left, box.top, box.right, box.bottom, 5, 5);
    SelectObject(hdc, oldBr);
    SelectObject(hdc, oldPen);
    DeleteObject(fillBr);
    DeleteObject(borderPen);

    if (checked) {
        HPEN chkPen = CreatePen(PS_SOLID, 2, RGB(255, 255, 255));
        HGDIOBJ op = SelectObject(hdc, chkPen);
        MoveToEx(hdc, box.left + 4, box.top + 9, nullptr);
        LineTo(hdc, box.left + 8, box.top + 13);
        LineTo(hdc, box.left + 14, box.top + 5);
        SelectObject(hdc, op);
        DeleteObject(chkPen);
    }

    RECT txtRc{rc.left + 28, rc.top, rc.right, rc.bottom};
    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, RGB(230, 232, 236));
    SelectObject(hdc, g_ui.hFontBody);
    DrawTextW(hdc, label, -1, &txtRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
}

std::wstring BrowseFolderDialog(HWND owner, const std::wstring& currentPath) {
    std::wstring chosen;
    IFileDialog* pfd = nullptr;
    if (SUCCEEDED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_IFileDialog, reinterpret_cast<void**>(&pfd))) && pfd) {
        DWORD opts = 0;
        pfd->GetOptions(&opts);
        pfd->SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM);
        pfd->SetTitle(L"Выберите папку для установки AntiRAT");
        if (SUCCEEDED(pfd->Show(owner))) {
            IShellItem* psi = nullptr;
            if (SUCCEEDED(pfd->GetResult(&psi)) && psi) {
                PWSTR pszPath = nullptr;
                if (SUCCEEDED(psi->GetDisplayName(SIGDN_FILESYSPATH, &pszPath)) && pszPath) {
                    std::filesystem::path p(pszPath);
                    std::wstring leaf = p.filename().wstring();
                    for (auto& c : leaf) c = static_cast<wchar_t>(towlower(c));
                    if (leaf != L"antirat") p /= L"AntiRAT";
                    chosen = p.wstring();
                    CoTaskMemFree(pszPath);
                }
                psi->Release();
            }
        }
        pfd->Release();
    }
    return chosen.empty() ? currentPath : chosen;
}

LRESULT CALLBACK SetupWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    static RECT rcCb1{32, 198, 490, 222};
    static RECT rcCb2{32, 228, 490, 252};
    static RECT rcCb3{32, 258, 490, 282};

    switch (msg) {
        case WM_CREATE: {
            BOOL dark = TRUE;
            DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark, sizeof(dark));

            g_ui.hLogo = static_cast<HICON>(LoadImageW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(1), IMAGE_ICON, 40, 40, LR_DEFAULTCOLOR));
            g_ui.hBgBrush = CreateSolidBrush(RGB(24, 26, 31));
            g_ui.hCardBrush = CreateSolidBrush(RGB(33, 36, 43));

            g_ui.hFontTitle = CreateFontW(-22, 0, 0, 0, FW_EXTRABOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                          OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
            g_ui.hFontSub = CreateFontW(-13, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                        OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
            g_ui.hFontBody = CreateFontW(-14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                         OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
            g_ui.hFontBold = CreateFontW(-14, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                         OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");

            std::wstring defDir = DefaultInstallDirectory();
            g_ui.hEditPath = CreateWindowExW(
                0, L"EDIT", defDir.c_str(),
                WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
                34, 138, 362, 28, hwnd, reinterpret_cast<HMENU>(IDC_PATH_EDIT), GetModuleHandleW(nullptr), nullptr);
            SendMessageW(g_ui.hEditPath, WM_SETFONT, reinterpret_cast<WPARAM>(g_ui.hFontBody), TRUE);

            g_ui.hBtnBrowse = CreateWindowExW(
                0, L"BUTTON", L"Обзор...",
                WS_CHILD | WS_VISIBLE | BS_OWNERDRAW,
                406, 136, 92, 32, hwnd, reinterpret_cast<HMENU>(IDC_BROWSE_BTN), GetModuleHandleW(nullptr), nullptr);

            g_ui.hBtnInstall = CreateWindowExW(
                0, L"BUTTON", L"Установить",
                WS_CHILD | WS_VISIBLE | BS_OWNERDRAW,
                368, 352, 130, 36, hwnd, reinterpret_cast<HMENU>(IDC_INSTALL_BTN), GetModuleHandleW(nullptr), nullptr);

            g_ui.hBtnCancel = CreateWindowExW(
                0, L"BUTTON", L"Отмена",
                WS_CHILD | WS_VISIBLE | BS_OWNERDRAW,
                258, 352, 98, 36, hwnd, reinterpret_cast<HMENU>(IDC_CANCEL_BTN), GetModuleHandleW(nullptr), nullptr);
            return 0;
        }

        case WM_CTLCOLOREDIT: {
            HDC hdc = reinterpret_cast<HDC>(wParam);
            SetTextColor(hdc, RGB(230, 232, 236));
            SetBkColor(hdc, RGB(33, 36, 43));
            return reinterpret_cast<LRESULT>(g_ui.hCardBrush);
        }

        case WM_DRAWITEM: {
            auto* dis = reinterpret_cast<LPDRAWITEMSTRUCT>(lParam);
            if (!dis) return FALSE;
            bool primary = (dis->CtlID == IDC_INSTALL_BTN);
            bool disabled = (dis->itemState & ODS_DISABLED) != 0;
            bool pressed = (dis->itemState & ODS_SELECTED) != 0;

            COLORREF bg = primary ? (pressed ? RGB(59, 108, 224) : RGB(76, 126, 243))
                                  : (pressed ? RGB(45, 50, 61) : RGB(33, 36, 43));
            if (disabled) bg = RGB(46, 50, 61);

            HBRUSH br = CreateSolidBrush(bg);
            HPEN pen = CreatePen(PS_SOLID, 1, primary ? bg : RGB(56, 62, 74));
            HGDIOBJ obr = SelectObject(dis->hDC, br);
            HGDIOBJ open = SelectObject(dis->hDC, pen);
            FillRect(dis->hDC, &dis->rcItem, g_ui.hBgBrush);
            RoundRect(dis->hDC, dis->rcItem.left, dis->rcItem.top, dis->rcItem.right, dis->rcItem.bottom, 8, 8);
            SelectObject(dis->hDC, obr);
            SelectObject(dis->hDC, open);
            DeleteObject(br);
            DeleteObject(pen);

            wchar_t txt[64]{};
            GetWindowTextW(dis->hwndItem, txt, 64);
            SetBkMode(dis->hDC, TRANSPARENT);
            SetTextColor(dis->hDC, disabled ? RGB(130, 136, 148) : (primary ? RGB(255, 255, 255) : RGB(230, 232, 236)));
            SelectObject(dis->hDC, primary ? g_ui.hFontBold : g_ui.hFontBody);
            DrawTextW(dis->hDC, txt, -1, &dis->rcItem, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            return TRUE;
        }

        case WM_LBUTTONDOWN: {
            if (g_ui.installing) return 0;
            POINT pt{LOWORD(lParam), HIWORD(lParam)};
            if (PtInRect(&rcCb1, pt)) {
                g_ui.optDesktop = !g_ui.optDesktop;
                InvalidateRect(hwnd, &rcCb1, FALSE);
            } else if (PtInRect(&rcCb2, pt)) {
                g_ui.optStartMenu = !g_ui.optStartMenu;
                InvalidateRect(hwnd, &rcCb2, FALSE);
            } else if (PtInRect(&rcCb3, pt)) {
                g_ui.optLaunch = !g_ui.optLaunch;
                InvalidateRect(hwnd, &rcCb3, FALSE);
            }
            return 0;
        }

        case WM_COMMAND: {
            int id = LOWORD(wParam);
            if (id == IDC_CANCEL_BTN && !g_ui.installing) {
                PostQuitMessage(0);
            } else if (id == IDC_BROWSE_BTN && !g_ui.installing) {
                wchar_t cur[MAX_PATH * 2]{};
                GetWindowTextW(g_ui.hEditPath, cur, MAX_PATH * 2);
                std::wstring picked = BrowseFolderDialog(hwnd, cur);
                SetWindowTextW(g_ui.hEditPath, picked.c_str());
            } else if (id == IDC_INSTALL_BTN && !g_ui.installing) {
                if (g_ui.finished) {
                    if (g_ui.optLaunch) {
                        wchar_t dirBuf[MAX_PATH * 2]{};
                        GetWindowTextW(g_ui.hEditPath, dirBuf, MAX_PATH * 2);
                        std::filesystem::path appExe = !g_ui.mainLauncherPath.empty()
                            ? g_ui.mainLauncherPath
                            : (std::filesystem::path(dirBuf) / L"antirat_gui.exe");
                        ShellExecuteW(nullptr, L"open", appExe.c_str(), nullptr, dirBuf, SW_SHOWNORMAL);
                    }
                    PostQuitMessage(0);
                    return 0;
                }

                wchar_t dirBuf[MAX_PATH * 2]{};
                GetWindowTextW(g_ui.hEditPath, dirBuf, MAX_PATH * 2);
                std::wstring targetDirStr = dirBuf;
                if (targetDirStr.size() < 4) {
                    MessageBoxW(hwnd, L"Укажите корректную папку для установки.", L"Установка AntiRAT", MB_OK | MB_ICONWARNING);
                    return 0;
                }

                g_ui.installing = true;
                EnableWindow(g_ui.hEditPath, FALSE);
                EnableWindow(g_ui.hBtnBrowse, FALSE);
                EnableWindow(g_ui.hBtnInstall, FALSE);
                EnableWindow(g_ui.hBtnCancel, FALSE);

                bool mkDesk = g_ui.optDesktop;
                bool mkStart = g_ui.optStartMenu;
                std::thread([targetDirStr, mkDesk, mkStart]() {
                    std::wstring err;
                    bool ok = ExtractEmbeddedPackage(targetDirStr, mkDesk, mkStart, err);
                    if (!ok) {
                        std::lock_guard<std::mutex> lk(g_ui.statusMtx);
                        g_ui.statusText = err;
                    }
                    PostMessageW(g_ui.hwnd, WM_SETUP_DONE, ok ? 1 : 0, 0);
                }).detach();
            }
            return 0;
        }

        case WM_SETUP_PROGRESS: {
            RECT rProg{24, 294, 506, 344};
            InvalidateRect(hwnd, &rProg, FALSE);
            return 0;
        }

        case WM_SETUP_DONE: {
            g_ui.installing = false;
            if (wParam == 1) {
                g_ui.finished = true;
                SetWindowTextW(g_ui.hBtnInstall, L"Готово");
                EnableWindow(g_ui.hBtnInstall, TRUE);
                InvalidateRect(hwnd, nullptr, FALSE);
            } else {
                std::wstring err;
                {
                    std::lock_guard<std::mutex> lk(g_ui.statusMtx);
                    err = g_ui.statusText;
                }
                MessageBoxW(hwnd, err.c_str(), L"Ошибка установки AntiRAT", MB_OK | MB_ICONERROR);
                EnableWindow(g_ui.hEditPath, TRUE);
                EnableWindow(g_ui.hBtnBrowse, TRUE);
                EnableWindow(g_ui.hBtnInstall, TRUE);
                EnableWindow(g_ui.hBtnCancel, TRUE);
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            return 0;
        }

        case WM_PAINT: {
            PAINTSTRUCT ps{};
            HDC hdc = BeginPaint(hwnd, &ps);
            RECT rcClient{};
            GetClientRect(hwnd, &rcClient);

            HDC memDc = CreateCompatibleDC(hdc);
            HBITMAP memBmp = CreateCompatibleBitmap(hdc, rcClient.right, rcClient.bottom);
            HGDIOBJ oldBmp = SelectObject(memDc, memBmp);

            FillRect(memDc, &rcClient, g_ui.hBgBrush);

            RECT hdrLine{0, 88, rcClient.right, 89};
            HBRUSH borderBr = CreateSolidBrush(RGB(46, 50, 61));
            FillRect(memDc, &hdrLine, borderBr);

            if (g_ui.hLogo) {
                DrawIconEx(memDc, 28, 24, g_ui.hLogo, 40, 40, 0, nullptr, DI_NORMAL);
            }

            SetBkMode(memDc, TRANSPARENT);
            SelectObject(memDc, g_ui.hFontTitle);
            SetTextColor(memDc, RGB(230, 232, 236));
            RECT rcAnti{80, 21, 145, 50};
            DrawTextW(memDc, L"ANTI", -1, &rcAnti, DT_LEFT | DT_SINGLELINE);

            SetTextColor(memDc, RGB(218, 72, 72));
            RECT rcRat{138, 21, 220, 50};
            DrawTextW(memDc, L"RAT", -1, &rcRat, DT_LEFT | DT_SINGLELINE);

            SelectObject(memDc, g_ui.hFontSub);
            SetTextColor(memDc, RGB(154, 160, 172));
            RECT rcSub{80, 49, 500, 72};
            DrawTextW(memDc, L"Мастер установки v1.2 • Защита от троянов удалённого доступа", -1, &rcSub, DT_LEFT | DT_SINGLELINE);

            SelectObject(memDc, g_ui.hFontBold);
            SetTextColor(memDc, RGB(230, 232, 236));
            RECT rcLblDir{28, 108, 490, 130};
            DrawTextW(memDc, L"Папка установки:", -1, &rcLblDir, DT_LEFT | DT_SINGLELINE);

            HPEN editPen = CreatePen(PS_SOLID, 1, RGB(56, 62, 74));
            HGDIOBJ oldP = SelectObject(memDc, editPen);
            HGDIOBJ oldB = SelectObject(memDc, g_ui.hCardBrush);
            RoundRect(memDc, 28, 134, 400, 170, 8, 8);
            SelectObject(memDc, oldP);
            SelectObject(memDc, oldB);
            DeleteObject(editPen);

            DrawCheckboxRow(memDc, rcCb1, g_ui.optDesktop, L"Создать ярлык на Рабочем столе");
            DrawCheckboxRow(memDc, rcCb2, g_ui.optStartMenu, L"Добавить программу в меню «Пуск»");
            DrawCheckboxRow(memDc, rcCb3, g_ui.optLaunch, L"Запустить AntiRAT после завершения установки");

            std::wstring stMsg;
            int pct = 0;
            {
                std::lock_guard<std::mutex> lk(g_ui.statusMtx);
                stMsg = g_ui.statusText;
                pct = g_ui.progressPct;
            }

            SelectObject(memDc, g_ui.hFontSub);
            SetTextColor(memDc, RGB(154, 160, 172));
            RECT rcStat{28, 298, 500, 318};
            DrawTextW(memDc, stMsg.c_str(), -1, &rcStat, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);

            RECT barBg{28, 322, 498, 332};
            HBRUSH trackBr = CreateSolidBrush(RGB(38, 42, 51));
            FillRect(memDc, &barBg, trackBr);
            DeleteObject(trackBr);

            if (pct > 0) {
                int fillW = ((barBg.right - barBg.left) * std::min(100, pct)) / 100;
                RECT barFg{barBg.left, barBg.top, barBg.left + fillW, barBg.bottom};
                HBRUSH fillBr = CreateSolidBrush(g_ui.finished ? RGB(59, 165, 93) : RGB(76, 126, 243));
                FillRect(memDc, &barFg, fillBr);
                DeleteObject(fillBr);
            }

            DeleteObject(borderBr);
            BitBlt(hdc, 0, 0, rcClient.right, rcClient.bottom, memDc, 0, 0, SRCCOPY);
            SelectObject(memDc, oldBmp);
            DeleteObject(memBmp);
            DeleteDC(memDc);
            EndPaint(hwnd, &ps);
            return 0;
        }

        case WM_CLOSE:
            if (!g_ui.installing) DestroyWindow(hwnd);
            return 0;

        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

}

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, PWSTR, int nCmdShow) {
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);

    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    bool silent = false;
    bool noUac = false;
    bool launchAfter = false;
    std::wstring customDir;
    if (argv) {
        for (int i = 1; i < argc; ++i) {
            std::wstring a = argv[i];
            if (a == L"--silent" || a == L"/S") silent = true;
            else if (a == L"--no-uac") noUac = true;
            else if (a == L"--launch-after") launchAfter = true;
            else if (a == L"--dir" && i + 1 < argc) customDir = argv[++i];
        }
        LocalFree(argv);
    }

    if (!noUac) {
        HANDLE hTok = nullptr;
        bool elev = false;
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hTok)) {
            TOKEN_ELEVATION te{};
            DWORD sz = sizeof(te);
            elev = (GetTokenInformation(hTok, TokenElevation, &te, sz, &sz) != FALSE && te.TokenIsElevated != 0);
            CloseHandle(hTok);
        }
        if (!elev) {
            wchar_t selfPath[MAX_PATH * 2]{};
            GetModuleFileNameW(nullptr, selfPath, MAX_PATH * 2);
            auto quoteArg = [](const std::wstring& s) -> std::wstring {
                std::wstring q = L"\"";
                size_t bs = 0;
                for (wchar_t ch : s) {
                    if (ch == L'\\') {
                        ++bs;
                    } else if (ch == L'"') {
                        q.append(bs * 2 + 1, L'\\');
                        q.push_back(L'"');
                        bs = 0;
                    } else {
                        q.append(bs, L'\\');
                        q.push_back(ch);
                        bs = 0;
                    }
                }
                q.append(bs * 2, L'\\');
                q.push_back(L'"');
                return q;
            };
            std::wstring fwd = L"--no-uac";
            if (silent) fwd += L" --silent";
            if (launchAfter) fwd += L" --launch-after";
            if (!customDir.empty()) fwd += L" --dir " + quoteArg(customDir);
            if (reinterpret_cast<INT_PTR>(ShellExecuteW(nullptr, L"runas", selfPath, fwd.c_str(), nullptr, SW_SHOWNORMAL)) > 32) {
                return 0;
            }
        }
    }

    if (silent) {
        std::wstring err;
        std::wstring dir = customDir.empty() ? DefaultInstallDirectory() : customDir;
        if (!ExtractEmbeddedPackage(dir, true, true, err)) return 1;
        if (launchAfter && !g_ui.mainLauncherPath.empty() && std::filesystem::exists(g_ui.mainLauncherPath)) {
            ShellExecuteW(nullptr, L"open", g_ui.mainLauncherPath.c_str(), nullptr,
                          g_ui.mainLauncherPath.parent_path().c_str(), SW_SHOWNORMAL);
        }
        return 0;
    }

    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = SetupWndProc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hIcon = LoadIconW(hInst, MAKEINTRESOURCEW(1));
    wc.hIconSm = wc.hIcon;
    wc.lpszClassName = L"AntiRatSetupWindowClass";
    RegisterClassExW(&wc);

    int winW = 534;
    int winH = 442;
    int posX = (GetSystemMetrics(SM_CXSCREEN) - winW) / 2;
    int posY = (GetSystemMetrics(SM_CYSCREEN) - winH) / 2;

    DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
    HWND hwnd = CreateWindowExW(
        0, wc.lpszClassName, L"Установка AntiRAT v1.2",
        style, posX, posY, winW, winH,
        nullptr, nullptr, hInst, nullptr);

    if (!hwnd) {
        CoUninitialize();
        return 1;
    }

    g_ui.hwnd = hwnd;
    ShowWindow(hwnd, nCmdShow);
    UpdateWindow(hwnd);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    CoUninitialize();
    return 0;
}
