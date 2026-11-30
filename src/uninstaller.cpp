#include <windows.h>
#include <aclapi.h>
#include <bcrypt.h>
#include <shellapi.h>
#include <shlobj.h>
#include <tlhelp32.h>
#include <filesystem>
#include <string>
#include <vector>

namespace {

std::wstring QuoteArg(const std::wstring& s) {
    return L"\"" + s + L"\"";
}

void EnableStopPrivilege() {
    HANDLE hTok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hTok)) return;
    for (const wchar_t* priv : {SE_DEBUG_NAME, L"SeTakeOwnershipPrivilege", L"SeRestorePrivilege", L"SeBackupPrivilege"}) {
        TOKEN_PRIVILEGES tp{};
        if (LookupPrivilegeValueW(nullptr, priv, &tp.Privileges[0].Luid)) {
            tp.PrivilegeCount = 1;
            tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            AdjustTokenPrivileges(hTok, FALSE, &tp, sizeof(tp), nullptr, nullptr);
        }
    }
    CloseHandle(hTok);
}

void FallbackUnlockInstallTree(const std::filesystem::path& installDir) {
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
    if (std::filesystem::exists(installDir, ec)) {
        unlockOne(installDir.wstring());
        for (const auto& entry : std::filesystem::recursive_directory_iterator(
                 installDir, std::filesystem::directory_options::skip_permission_denied, ec)) {
            unlockOne(entry.path().wstring());
        }
    }
    FreeSid(pSystem);
    FreeSid(pAdmins);
}

bool IsElevatedLocal() {
    HANDLE hTok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hTok)) return false;
    TOKEN_ELEVATION te{};
    DWORD sz = sizeof(te);
    bool ok = GetTokenInformation(hTok, TokenElevation, &te, sz, &sz) != FALSE && te.TokenIsElevated != 0;
    CloseHandle(hTok);
    return ok;
}

void TerminateProcessesInDir(const std::filesystem::path& dir) {
    EnableStopPrivilege();
    std::error_code ec;
    auto normDir = std::filesystem::weakly_canonical(dir, ec);
    std::wstring prefix = normDir.wstring();
    for (auto& c : prefix) c = static_cast<wchar_t>(towlower(c));
    if (!prefix.empty() && prefix.back() != L'\\') prefix.push_back(L'\\');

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
            wchar_t buf[MAX_PATH * 2]{};
            DWORD sz = MAX_PATH * 2;
            bool match = false;
            if (QueryFullProcessImageNameW(hq, 0, buf, &sz)) {
                std::wstring p(buf, sz);
                for (auto& c : p) c = static_cast<wchar_t>(towlower(c));
                match = (p.rfind(prefix, 0) == 0);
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

void RemoveShortcutsAndRegistry() {
    wchar_t folder[MAX_PATH]{};
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_DESKTOPDIRECTORY, nullptr, 0, folder))) {
        std::error_code ec;
        std::filesystem::remove(std::filesystem::path(folder) / L"AntiRAT.lnk", ec);
    }
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_PROGRAMS, nullptr, 0, folder))) {
        std::error_code ec;
        std::filesystem::remove_all(std::filesystem::path(folder) / L"AntiRAT", ec);
        std::filesystem::remove(std::filesystem::path(folder) / L"AntiRAT.lnk", ec);
    }
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\AntiRAT");
}

bool IsSafeInstallDir(const std::filesystem::path& p) {
    std::wstring w = p.wstring();
    for (auto& c : w) c = static_cast<wchar_t>(towlower(c));
    while (!w.empty() && (w.back() == L'\\' || w.back() == L'/')) w.pop_back();
    if (w.size() < 10) return false;
    if (w.find(L"antirat") == std::wstring::npos) return false;
    return true;
}

}

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);

    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);

    bool silent = false;
    bool noUac = false;
    std::wstring finalizeTarget;
    if (argv) {
        for (int i = 1; i < argc; ++i) {
            std::wstring a = argv[i];
            if (a == L"--silent") {
                silent = true;
            } else if (a == L"--no-uac") {
                noUac = true;
            } else if (a == L"--finalize-delete" && i + 1 < argc) {
                finalizeTarget = argv[++i];
            }
        }
        LocalFree(argv);
    }

    if (finalizeTarget.empty() && !noUac && !IsElevatedLocal()) {
        wchar_t selfPath[MAX_PATH * 2]{};
        GetModuleFileNameW(nullptr, selfPath, MAX_PATH * 2);
        std::wstring args = silent ? L"--silent --no-uac" : L"--no-uac";
        if (reinterpret_cast<INT_PTR>(ShellExecuteW(nullptr, L"runas", selfPath, args.c_str(), nullptr, SW_SHOWNORMAL)) > 32) {
            return 0;
        }
    }

    if (!finalizeTarget.empty()) {
        std::filesystem::path targetDir(finalizeTarget);
        if (IsSafeInstallDir(targetDir)) {
            for (int attempt = 0; attempt < 15; ++attempt) {
                Sleep(300);
                std::error_code ec;
                std::filesystem::remove_all(targetDir, ec);
                if (!std::filesystem::exists(targetDir, ec)) break;
            }
        }
        wchar_t selfPath[MAX_PATH * 2]{};
        GetModuleFileNameW(nullptr, selfPath, MAX_PATH * 2);
        MoveFileExW(selfPath, nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
        if (!silent) {
            MessageBoxW(nullptr, L"Программа AntiRAT полностью удалена с компьютера.", L"Удаление AntiRAT", MB_OK | MB_ICONINFORMATION);
        }
        return 0;
    }

    if (!silent) {
        int ans = MessageBoxW(
            nullptr,
            L"Вы действительно хотите удалить AntiRAT и все его файлы с компьютера?",
            L"Удаление AntiRAT",
            MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2
        );
        if (ans != IDYES) return 0;
    }

    wchar_t selfBuf[MAX_PATH * 2]{};
    GetModuleFileNameW(nullptr, selfBuf, MAX_PATH * 2);
    std::filesystem::path selfExe(selfBuf);
    std::filesystem::path installDir = selfExe.parent_path();

    TerminateProcessesInDir(installDir);
    std::filesystem::path shieldDll = installDir / L"antirat_shield.dll";
    if (std::filesystem::exists(shieldDll)) {
        HMODULE hSh = LoadLibraryW(shieldDll.c_str());
        if (hSh) {
            using FnReleaseGuards = void(*)(const wchar_t*);
            auto fn = reinterpret_cast<FnReleaseGuards>(reinterpret_cast<void*>(GetProcAddress(hSh, "AntiRatReleaseGuards")));
            if (fn) {
                fn(installDir.wstring().c_str());
            }
            FreeLibrary(hSh);
        }
    }
    FallbackUnlockInstallTree(installDir);
    RemoveShortcutsAndRegistry();

    if (IsSafeInstallDir(installDir)) {
        std::error_code ec;
        std::filesystem::path stageDir = L"C:\\ProgramData\\AntiRAT";
        std::filesystem::create_directories(stageDir, ec);
        if (ec || !std::filesystem::exists(stageDir, ec)) {
            wchar_t tmpDir[MAX_PATH + 1]{};
            DWORD n = GetTempPathW(MAX_PATH, tmpDir);
            if (n == 0 || n > MAX_PATH) return 0;
            stageDir = tmpDir;
        }
        uint8_t rnd[6]{};
        BCryptGenRandom(nullptr, rnd, sizeof(rnd), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        wchar_t hexBuf[32]{};
        wsprintfW(hexBuf, L"antirat_uninst_%02x%02x%02x%02x.exe", rnd[0], rnd[1], rnd[2], rnd[3]);
        std::filesystem::path tmpExe = stageDir / hexBuf;
        std::filesystem::copy_file(selfExe, tmpExe, std::filesystem::copy_options::overwrite_existing, ec);
        if (!ec) {
            std::wstring cmd = QuoteArg(tmpExe.wstring()) + L" --finalize-delete " + QuoteArg(installDir.wstring());
            if (silent) cmd += L" --silent";
            STARTUPINFOW si{};
            si.cb = sizeof(si);
            PROCESS_INFORMATION pi{};
            std::wstring wStage = stageDir.wstring();
            if (CreateProcessW(tmpExe.c_str(), cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, wStage.c_str(), &si, &pi)) {
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                return 0;
            }
        }
    }

    return 0;
}
