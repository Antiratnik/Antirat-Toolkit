#include <windows.h>
#include <shellapi.h>
#include <shobjidl.h>
#include <winhttp.h>
#include <wintrust.h>
#include <softpub.h>
#include <bcrypt.h>
#if __has_include("self_defense.hpp")
#include "self_defense.hpp"
#endif
#if __has_include("launcher_pins.hpp")
#include "launcher_pins.hpp"
#endif
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <unordered_map>
#include <vector>

#ifndef PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY
#define PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY 0x00020007
#endif
#ifndef PROCESS_CREATION_MITIGATION_POLICY_HEAP_TERMINATE_ALWAYS_ON
#define PROCESS_CREATION_MITIGATION_POLICY_HEAP_TERMINATE_ALWAYS_ON (0x00000001ULL << 12)
#endif
#ifndef PROCESS_CREATION_MITIGATION_POLICY_BOTTOM_UP_ASLR_ALWAYS_ON
#define PROCESS_CREATION_MITIGATION_POLICY_BOTTOM_UP_ASLR_ALWAYS_ON (0x00000001ULL << 16)
#endif
#ifndef PROCESS_CREATION_MITIGATION_POLICY_HIGH_ENTROPY_ASLR_ALWAYS_ON
#define PROCESS_CREATION_MITIGATION_POLICY_HIGH_ENTROPY_ASLR_ALWAYS_ON (0x00000001ULL << 20)
#endif
#ifndef PROCESS_CREATION_MITIGATION_POLICY_EXTENSION_POINT_DISABLE_ALWAYS_ON
#define PROCESS_CREATION_MITIGATION_POLICY_EXTENSION_POINT_DISABLE_ALWAYS_ON (0x00000001ULL << 32)
#endif
#ifndef PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON
#define PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON (0x00000001ULL << 52)
#endif
#ifndef PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON
#define PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON (0x00000001ULL << 56)
#endif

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

bool VerifySignedBinaryLocal(const std::filesystem::path& filePath) {
    WINTRUST_FILE_INFO fi{};
    fi.cbStruct = sizeof(fi);
    std::wstring wpath = filePath.wstring();
    fi.pcwszFilePath = wpath.c_str();

    GUID policyGuid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA wd{};
    wd.cbStruct = sizeof(wd);
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;

    LONG status = WinVerifyTrust(nullptr, &policyGuid, &wd);
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &policyGuid, &wd);
    return status == ERROR_SUCCESS;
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

    std::error_code ec;
    std::filesystem::path stageDir = L"C:\\ProgramData\\AntiRAT";
    std::filesystem::create_directories(stageDir, ec);
    if (ec || !std::filesystem::exists(stageDir, ec)) {
        wchar_t tmpDir[MAX_PATH]{};
        GetTempPathW(MAX_PATH, tmpDir);
        stageDir = tmpDir;
    }
    std::filesystem::path setupPath = stageDir / L"MicrosoftEdgeWebview2Setup.exe";
    if (DownloadHttpsBinary(L"https://go.microsoft.com/fwlink/p/?LinkId=2124703", setupPath)) {
        if (VerifySignedBinaryLocal(setupPath)) {
            std::wstring cmd = L"\"" + setupPath.wstring() + L"\" /silent /install";
            STARTUPINFOW si{};
            si.cb = sizeof(si);
            PROCESS_INFORMATION pi{};
            if (CreateProcessW(setupPath.c_str(), cmd.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
                WaitForSingleObject(pi.hProcess, 120000);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
        }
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

std::string ComputeFileSha256Hex(const std::filesystem::path& filePath) {
    std::ifstream in(filePath, std::ios::binary);
    if (!in) return {};
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) return {};
    DWORD objLen = 0, cbRes = 0;
    BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objLen), sizeof(objLen), &cbRes, 0);
    std::vector<uint8_t> hashObj(objLen);
    std::string hexOut;
    if (BCryptCreateHash(hAlg, &hHash, hashObj.data(), objLen, nullptr, 0, 0) == 0) {
        std::vector<char> buf(65536);
        while (in.good()) {
            in.read(buf.data(), static_cast<std::streamsize>(buf.size()));
            std::streamsize got = in.gcount();
            if (got > 0) {
                BCryptHashData(hHash, reinterpret_cast<PUCHAR>(buf.data()), static_cast<ULONG>(got), 0);
            }
        }
        uint8_t digest[32]{};
        if (BCryptFinishHash(hHash, digest, sizeof(digest), 0) == 0) {
            static const char* kHex = "0123456789abcdef";
            hexOut.reserve(64);
            for (uint8_t b : digest) {
                hexOut.push_back(kHex[b >> 4]);
                hexOut.push_back(kHex[b & 0x0F]);
            }
        }
        BCryptDestroyHash(hHash);
    }
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return hexOut;
}

[[maybe_unused]] bool VerifyPinnedSha256(const std::filesystem::path& filePath, const char* expectedHex, const wchar_t* label) {
    if (!expectedHex || !expectedHex[0]) return true;
    std::string actual = ComputeFileSha256Hex(filePath);
    if (actual.size() == 64 && actual == expectedHex) return true;
    std::wstring msg = L"Нарушена целостность компонента ";
    msg += label;
    msg += L" (SHA-256 не совпадает).\nЗапуск заблокирован для защиты системы. Переустановите AntiRAT.";
    MessageBoxW(nullptr, msg.c_str(), L"AntiRAT — Защита от подмены", MB_ICONERROR | MB_OK);
    return false;
}

bool IsReparsePointPath(const std::filesystem::path& p) {
    DWORD attrs = GetFileAttributesW(p.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

std::wstring ToLowerAsciiW(std::wstring s) {
    for (auto& ch : s) {
        if (ch >= L'A' && ch <= L'Z') ch = static_cast<wchar_t>(ch - L'A' + L'a');
    }
    return s;
}

bool VerifyInstallDirIntegrity(const std::filesystem::path& uiDir) {
    for (const auto& chk : {uiDir, uiDir / L"_internal", uiDir / L"rules",
                            uiDir / L"antirat_ui.exe", uiDir / L"antirat.exe",
                            uiDir / L"antirat_shield.dll"}) {
        if (IsReparsePointPath(chk)) {
            std::wstring msg = L"Обнаружена подмена пути (символическая ссылка / junction): ";
            msg += chk.filename().wstring();
            msg += L"\nЗапуск AntiRAT заблокирован.";
            MessageBoxW(nullptr, msg.c_str(), L"AntiRAT — Самозащита", MB_ICONERROR | MB_OK);
            return false;
        }
    }

    std::error_code ec;
    for (const auto& entry : std::filesystem::directory_iterator(uiDir, ec)) {
        if (!entry.is_regular_file(ec)) continue;
        std::wstring ext = ToLowerAsciiW(entry.path().extension().wstring());
        if (ext == L".dll") {
            std::wstring fn = ToLowerAsciiW(entry.path().filename().wstring());
            if (fn != L"antirat_shield.dll") {
                std::wstring msg = L"Обнаружена сторонняя DLL в корневой папке AntiRAT: ";
                msg += entry.path().filename().wstring();
                msg += L"\nЗапуск заблокирован для предотвращения DLL-hijacking.";
                MessageBoxW(nullptr, msg.c_str(), L"AntiRAT — Самозащита", MB_ICONERROR | MB_OK);
                return false;
            }
        }
    }

#ifdef ANTIRAT_HAS_INTERNAL_PINS
    std::filesystem::path intDir = uiDir / L"_internal";
    if (!std::filesystem::is_directory(intDir, ec)) {
        MessageBoxW(nullptr, L"Повреждена структура папки _internal.\nПереустановите AntiRAT.",
                    L"AntiRAT — Защита от подмены", MB_ICONERROR | MB_OK);
        return false;
    }

    std::unordered_map<std::wstring, std::string> expected;
    for (const auto& pin : kInternalPins) {
        if (!pin.rel || !pin.sha256) continue;
        std::wstring key = ToLowerAsciiW(pin.rel);
        std::replace(key.begin(), key.end(), L'/', L'\\');
        expected.emplace(std::move(key), std::string(pin.sha256));
    }

    for (const auto& entry : std::filesystem::recursive_directory_iterator(intDir, ec)) {
        if (IsReparsePointPath(entry.path())) {
            std::wstring msg = L"Обнаружена символическая ссылка внутри _internal: ";
            msg += entry.path().filename().wstring();
            MessageBoxW(nullptr, msg.c_str(), L"AntiRAT — Самозащита", MB_ICONERROR | MB_OK);
            return false;
        }
        if (!entry.is_regular_file(ec)) continue;
        std::wstring ext = ToLowerAsciiW(entry.path().extension().wstring());
        if (ext == L".dll" || ext == L".pyd" || ext == L".exe" || ext == L".zip") {
            std::wstring rel = ToLowerAsciiW(std::filesystem::relative(entry.path(), intDir, ec).wstring());
            std::replace(rel.begin(), rel.end(), L'/', L'\\');
            if (expected.find(rel) == expected.end()) {
                std::wstring msg = L"Обнаружен посторонний модуль в _internal: ";
                msg += rel;
                msg += L"\nЗапуск заблокирован.";
                MessageBoxW(nullptr, msg.c_str(), L"AntiRAT — Самозащита", MB_ICONERROR | MB_OK);
                return false;
            }
        }
    }

    for (const auto& kv : expected) {
        std::filesystem::path full = intDir / std::filesystem::path(kv.first);
        std::string actual = ComputeFileSha256Hex(full);
        if (actual.size() != 64 || actual != kv.second) {
            std::wstring label = L"_internal\\" + kv.first;
            VerifyPinnedSha256(full, kv.second.c_str(), label.c_str());
            return false;
        }
    }
#endif
    return true;
}

bool LaunchHardenedProcess(const std::wstring& exePath,
                           std::wstring cmdLine,
                           const std::wstring& workDir,
                           DWORD extraFlags,
                           PROCESS_INFORMATION& outPi) {
    DWORD64 mitPolicy =
        PROCESS_CREATION_MITIGATION_POLICY_HEAP_TERMINATE_ALWAYS_ON |
        PROCESS_CREATION_MITIGATION_POLICY_BOTTOM_UP_ASLR_ALWAYS_ON |
        PROCESS_CREATION_MITIGATION_POLICY_HIGH_ENTROPY_ASLR_ALWAYS_ON |
        PROCESS_CREATION_MITIGATION_POLICY_EXTENSION_POINT_DISABLE_ALWAYS_ON |
        PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON |
        PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON;

    SIZE_T attrSize = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &attrSize);
    if (attrSize > 0) {
        std::vector<uint8_t> attrBuf(attrSize);
        auto* pList = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attrBuf.data());
        if (InitializeProcThreadAttributeList(pList, 1, 0, &attrSize)) {
            bool attrOk = UpdateProcThreadAttribute(
                pList, 0, PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
                &mitPolicy, sizeof(mitPolicy), nullptr, nullptr) != FALSE;
            if (attrOk) {
                STARTUPINFOEXW sie{};
                sie.StartupInfo.cb = sizeof(sie);
                sie.lpAttributeList = pList;
                BOOL ok = CreateProcessW(
                    exePath.c_str(), cmdLine.data(), nullptr, nullptr, FALSE,
                    EXTENDED_STARTUPINFO_PRESENT | extraFlags,
                    nullptr, workDir.c_str(), &sie.StartupInfo, &outPi);
                DeleteProcThreadAttributeList(pList);
                if (ok) return true;
            } else {
                DeleteProcThreadAttributeList(pList);
            }
        }
    }

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    return CreateProcessW(exePath.c_str(), cmdLine.data(), nullptr, nullptr, FALSE,
                          extraFlags, nullptr, workDir.c_str(), &si, &outPi) != FALSE;
}

}

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR lpCmdLine, int) {
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);

    HANDLE hExistingMutex = OpenMutexW(SYNCHRONIZE, FALSE, L"Local\\AntiRAT_SingleInstance_Mutex_v1");
    if (hExistingMutex) {
        CloseHandle(hExistingMutex);
        HANDLE hWakeEv = OpenEventW(EVENT_MODIFY_STATE, FALSE, L"Local\\AntiRAT_Wakeup_Event_v1");
        if (hWakeEv) {
            SetEvent(hWakeEv);
            CloseHandle(hWakeEv);
            return 0;
        }
    }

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
        std::filesystem::path uiDir = standaloneUi.parent_path();
        if (!VerifyInstallDirIntegrity(uiDir)) return 1;
#ifdef ANTIRAT_PINNED_UI_SHA256
        if (!VerifyPinnedSha256(standaloneUi, ANTIRAT_PINNED_UI_SHA256, L"antirat_ui.exe")) return 1;
#endif
#ifdef ANTIRAT_PINNED_SHIELD_SHA256
        if (!VerifyPinnedSha256(uiDir / L"antirat_shield.dll", ANTIRAT_PINNED_SHIELD_SHA256, L"antirat_shield.dll")) return 1;
#endif
#ifdef ANTIRAT_PINNED_ENGINE_SHA256
        if (!VerifyPinnedSha256(uiDir / L"antirat.exe", ANTIRAT_PINNED_ENGINE_SHA256, L"antirat.exe")) return 1;
#endif
        std::wstring cmd = L"\"" + standaloneUi.wstring() + L"\"";
        PROCESS_INFORMATION pi{};
        std::wstring wdir = uiDir.wstring();
        if (LaunchHardenedProcess(standaloneUi.wstring(), cmd, wdir, 0, pi)) {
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
