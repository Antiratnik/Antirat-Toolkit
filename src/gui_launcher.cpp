#include <windows.h>
#include <shellapi.h>
#include <shobjidl.h>
#include <winhttp.h>
#if __has_include("self_defense.hpp")
#include "self_defense.hpp"
#endif
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace {

bool IsWebView2Installed() {
    const wchar_t* regPaths[] = {
        L"SOFTWARE\\WOW6432Node\\Microsoft\\EdgeUpdate\\Clients\\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
        L"SOFTWARE\\Microsoft\\EdgeUpdate\\Clients\\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
    };
    for (HKEY root : {HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER}) {
        for (const wchar_t* sub : regPaths) {
            HKEY hKey = nullptr;
            if (RegOpenKeyExW(root, sub, 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
                wchar_t pv[128]{};
                DWORD sz = sizeof(pv) - sizeof(wchar_t);
                bool ok = (RegQueryValueExW(hKey, L"pv", nullptr, nullptr, reinterpret_cast<LPBYTE>(pv), &sz) == ERROR_SUCCESS &&
                           pv[0] != L'\0' && std::wstring(pv) != L"0.0.0.0");
                RegCloseKey(hKey);
                if (ok) return true;
            }
        }
    }
    return false;
}

bool DownloadHttpsBinary(const wchar_t* url, const std::filesystem::path& dest) {
    URL_COMPONENTS uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256]{};
    wchar_t path[2048]{};
    uc.lpszHostName = host;
    uc.dwHostNameLength = 256;
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = 2048;
    if (!WinHttpCrackUrl(url, 0, 0, &uc) || uc.nScheme != INTERNET_SCHEME_HTTPS) return false;

    HINTERNET hSession = WinHttpOpen(L"AntiRAT-Setup/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                     WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) return false;
    WinHttpSetTimeouts(hSession, 5000, 7000, 15000, 20000);
    HINTERNET hConnect = WinHttpConnect(hSession, host, uc.nPort, 0);
    HINTERNET hReq = hConnect ? WinHttpOpenRequest(hConnect, L"GET", path, nullptr, WINHTTP_NO_REFERER,
                                                   WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE) : nullptr;
    bool ok = false;
    if (hReq && WinHttpSendRequest(hReq, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
        WinHttpReceiveResponse(hReq, nullptr)) {
        DWORD status = 0, ssz = sizeof(status);
        WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &status, &ssz, WINHTTP_NO_HEADER_INDEX);
        if (status == 200) {
            std::ofstream out(dest, std::ios::binary);
            size_t total = 0;
            DWORD avail = 0;
            while (out && WinHttpQueryDataAvailable(hReq, &avail) && avail > 0 && total + avail <= 8 * 1024 * 1024) {
                std::vector<char> buf(avail);
                DWORD got = 0;
                if (WinHttpReadData(hReq, buf.data(), avail, &got) && got > 0) {
                    out.write(buf.data(), got);
                    total += got;
                } else break;
            }
            ok = (total > 65536);
        }
    }
    if (hReq) WinHttpCloseHandle(hReq);
    if (hConnect) WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
    return ok;
}

void EnsureWebView2Runtime() {
    if (IsWebView2Installed()) return;
    int ans = MessageBoxW(
        nullptr,
        L"Для отображения интерфейса требуется системный компонент Microsoft Edge WebView2.\nСкачать и установить его автоматически (~2 МБ)?",
        L"AntiRAT",
        MB_ICONQUESTION | MB_YESNO
    );
    if (ans != IDYES) return;

    wchar_t tmpDir[MAX_PATH]{};
    GetTempPathW(MAX_PATH, tmpDir);
    std::filesystem::path setupPath = std::filesystem::path(tmpDir) / L"MicrosoftEdgeWebview2Setup.exe";
    if (DownloadHttpsBinary(L"https://go.microsoft.com/fwlink/p/?LinkId=2124703", setupPath)) {
        std::wstring cmd = L"\"" + setupPath.wstring() + L"\" /silent /install";
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        if (CreateProcessW(setupPath.c_str(), cmd.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
            WaitForSingleObject(pi.hProcess, 120000);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        std::error_code ec;
        std::filesystem::remove(setupPath, ec);
    }
}

std::wstring ResolveExecutableInPath(const wchar_t* exeName) {
    wchar_t buf[MAX_PATH * 2]{};
    DWORD len = SearchPathW(nullptr, exeName, nullptr, MAX_PATH * 2, buf, nullptr);
    if (len > 0 && len < MAX_PATH * 2) {
        return std::wstring(buf, len);
    }
    return {};
}

bool IsCurrentProcessElevated() {
    HANDLE hTok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hTok)) return false;
    TOKEN_ELEVATION te{};
    DWORD sz = sizeof(te);
    bool ok = GetTokenInformation(hTok, TokenElevation, &te, sz, &sz) != FALSE && te.TokenIsElevated != 0;
    CloseHandle(hTok);
    return ok;
}

}

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR lpCmdLine, int) {
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    wchar_t exeBuf[MAX_PATH * 2]{};
    GetModuleFileNameW(nullptr, exeBuf, MAX_PATH * 2);

    if (!IsCurrentProcessElevated() && (!lpCmdLine || wcsstr(lpCmdLine, L"--no-uac") == nullptr)) {
        HINSTANCE hSh = ShellExecuteW(nullptr, L"runas", exeBuf, L"--no-uac", nullptr, SW_SHOWNORMAL);
        if (reinterpret_cast<INT_PTR>(hSh) > 32) {
            return 0;
        }
    }

#if __has_include("self_defense.hpp")
    antirat::EnableSelfDefense(false);
#endif
    SetCurrentProcessExplicitAppUserModelID(L"AntiRAT.Toolkit.Desktop.v1");

    EnsureWebView2Runtime();

    std::filesystem::path selfDir = std::filesystem::path(exeBuf).parent_path();

    std::filesystem::path standaloneUi = selfDir / L"antirat_ui.exe";
    if (!std::filesystem::exists(standaloneUi) && std::filesystem::exists(selfDir.parent_path() / L"antirat_ui.exe")) {
        standaloneUi = selfDir.parent_path() / L"antirat_ui.exe";
    }
    if (!std::filesystem::exists(standaloneUi) &&
        std::filesystem::exists(selfDir.parent_path() / L"dist" / L"AntiRAT" / L"antirat_ui.exe")) {
        standaloneUi = selfDir.parent_path() / L"dist" / L"AntiRAT" / L"antirat_ui.exe";
    }
    if (std::filesystem::exists(standaloneUi)) {
        std::wstring cmd = L"\"" + standaloneUi.wstring() + L"\"";
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        std::wstring wdir = standaloneUi.parent_path().wstring();
        if (CreateProcessW(standaloneUi.c_str(), cmd.data(), nullptr, nullptr, FALSE, 0, nullptr, wdir.c_str(), &si, &pi)) {
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            return 0;
        }
    }

    std::filesystem::path guiScript = selfDir / L"antirat_gui.py";
    if (!std::filesystem::exists(guiScript) && std::filesystem::exists(selfDir.parent_path() / L"antirat_gui.py")) {
        guiScript = selfDir.parent_path() / L"antirat_gui.py";
    }

    if (!std::filesystem::exists(guiScript)) {
        MessageBoxW(nullptr, L"Не найден модуль графического интерфейса (antirat_ui.exe / antirat_gui.py).",
                    L"AntiRAT", MB_ICONERROR | MB_OK);
        return 1;
    }

    std::wstring pyExe = ResolveExecutableInPath(L"pythonw.exe");
    if (pyExe.empty()) {
        pyExe = ResolveExecutableInPath(L"python.exe");
    }
    if (pyExe.empty()) {
        MessageBoxW(nullptr, L"Для запуска из исходников необходим Python либо собранный пакет antirat_ui.exe.",
                    L"AntiRAT", MB_ICONERROR | MB_OK);
        return 1;
    }

    std::wstring cmdLine = L"\"" + pyExe + L"\" \"" + guiScript.wstring() + L"\"";
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    std::wstring workDir = guiScript.parent_path().wstring();

    if (!CreateProcessW(pyExe.c_str(), cmdLine.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, workDir.c_str(), &si, &pi)) {
        MessageBoxW(nullptr, L"Не удалось запустить окно интерфейса AntiRAT.",
                    L"AntiRAT", MB_ICONERROR | MB_OK);
        return 1;
    }

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}
