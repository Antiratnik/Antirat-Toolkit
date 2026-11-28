#include <windows.h>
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

void TerminateProcessesInDir(const std::filesystem::path& dir) {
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
            HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pe.th32ProcessID);
            if (!hp) continue;
            wchar_t buf[MAX_PATH * 2]{};
            DWORD sz = MAX_PATH * 2;
            if (QueryFullProcessImageNameW(hp, 0, buf, &sz)) {
                std::wstring p(buf, sz);
                for (auto& c : p) c = static_cast<wchar_t>(towlower(c));
                if (p.rfind(prefix, 0) == 0) {
                    TerminateProcess(hp, 0);
                    WaitForSingleObject(hp, 2000);
                }
            }
            CloseHandle(hp);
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
    std::wstring finalizeTarget;
    if (argv) {
        for (int i = 1; i < argc; ++i) {
            std::wstring a = argv[i];
            if (a == L"--silent") {
                silent = true;
            } else if (a == L"--finalize-delete" && i + 1 < argc) {
                finalizeTarget = argv[++i];
            }
        }
        LocalFree(argv);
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
    RemoveShortcutsAndRegistry();

    wchar_t tmpDir[MAX_PATH + 1]{};
    DWORD n = GetTempPathW(MAX_PATH, tmpDir);
    if (n > 0 && n <= MAX_PATH && IsSafeInstallDir(installDir)) {
        std::filesystem::path tmpExe = std::filesystem::path(tmpDir) / (L"antirat_uninst_" + std::to_wstring(GetTickCount64()) + L".exe");
        std::error_code ec;
        std::filesystem::copy_file(selfExe, tmpExe, std::filesystem::copy_options::overwrite_existing, ec);
        if (!ec) {
            std::wstring cmd = QuoteArg(tmpExe.wstring()) + L" --finalize-delete " + QuoteArg(installDir.wstring());
            if (silent) cmd += L" --silent";
            STARTUPINFOW si{};
            si.cb = sizeof(si);
            PROCESS_INFORMATION pi{};
            if (CreateProcessW(tmpExe.c_str(), cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, tmpDir, &si, &pi)) {
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                return 0;
            }
        }
    }

    return 0;
}
