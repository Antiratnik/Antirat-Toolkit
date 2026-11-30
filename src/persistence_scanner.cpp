#include "persistence_scanner.hpp"
#include "pe_trust.hpp"
#include "structural_detector.hpp"
#include <objbase.h>
#include <wbemidl.h>
#include <cstring>
#include <fstream>
#include <iostream>
#include <regex>

namespace antirat {

namespace {

std::wstring ReadTextFileAutoEncoding(const std::filesystem::path& p) {
    std::ifstream in(p, std::ios::binary | std::ios::ate);
    if (!in) return {};
    std::streamsize sz = in.tellg();
    if (sz <= 2 || sz > 1024 * 1024) return {};
    in.seekg(0, std::ios::beg);
    std::vector<uint8_t> buf((size_t)sz);
    if (!in.read(reinterpret_cast<char*>(buf.data()), sz)) return {};

    if (buf[0] == 0xFF && buf[1] == 0xFE) {
        size_t wchars = (buf.size() - 2) / 2;
        std::wstring out(wchars, L'\0');
        std::memcpy(out.data(), buf.data() + 2, wchars * 2);
        return out;
    }
    return Utf8ToWide(std::string(reinterpret_cast<const char*>(buf.data()), buf.size()));
}

std::wstring ExtractXmlTagW(const std::wstring& xml, const std::wstring& tag) {
    std::wstring openT = L"<" + tag + L">";
    std::wstring closeT = L"</" + tag + L">";
    size_t p1 = xml.find(openT);
    if (p1 == std::wstring::npos) return {};
    p1 += openT.size();
    size_t p2 = xml.find(closeT, p1);
    if (p2 == std::wstring::npos) return {};
    std::wstring val = xml.substr(p1, p2 - p1);
    while (!val.empty() && (val.front() == L' ' || val.front() == L'\r' || val.front() == L'\n' || val.front() == L'\t'))
        val.erase(val.begin());
    while (!val.empty() && (val.back() == L' ' || val.back() == L'\r' || val.back() == L'\n' || val.back() == L'\t'))
        val.pop_back();
    return val;
}

std::wstring GetWmiPropStr(IWbemClassObject* obj, const wchar_t* prop) {
    VARIANT vt{};
    VariantInit(&vt);
    std::wstring res;
    if (SUCCEEDED(obj->Get(prop, 0, &vt, nullptr, nullptr))) {
        if (vt.vt == VT_BSTR && vt.bstrVal) {
            res.assign(vt.bstrVal);
        }
    }
    VariantClear(&vt);
    return res;
}

}

PersistenceScanner::PersistenceScanner(const YaraEngine& yara) : yara_(yara) {}

std::vector<Finding> PersistenceScanner::RunAll(bool deep_drop_scan) const {
    std::vector<Finding> out;
    ScanRegistryAutoruns(out);
    ScanWinlogonAndIFEO(out);
    ScanComAndUacBypassHijacks(out);
    ScanWebRatAndLiberiumFootprints(out);
    ScanWmiRatSubscriptions(out);
    ScanDefenderTampering(out);
    ScanWindowsServices(out);
    ScanScheduledTasksXml(out);
    ScanStartupFolders(out);
    ScanRemovableUsbWorms(out);
    ScanNetshPrintLsaMonitors(out);
    ScanActiveSetupDiscordAndShortcuts(out);
    ScanHostsFile(out);
    if (deep_drop_scan) {
        ScanDropDirectoriesYara(out);
    }
    return out;
}

void PersistenceScanner::ScanRegistryAutoruns(std::vector<Finding>& out) const {
    struct RegTarget { HKEY hive; const wchar_t* hive_name; const wchar_t* subkey; };
    static const RegTarget targets[] = {
        {HKEY_CURRENT_USER,  L"HKCU", L"Software\\Microsoft\\Windows\\CurrentVersion\\Run"},
        {HKEY_CURRENT_USER,  L"HKCU", L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"},
        {HKEY_LOCAL_MACHINE, L"HKLM", L"Software\\Microsoft\\Windows\\CurrentVersion\\Run"},
        {HKEY_LOCAL_MACHINE, L"HKLM", L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"},
        {HKEY_LOCAL_MACHINE, L"HKLM", L"Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run"}
    };

    static const std::regex cmdSuspicious(
        R"((powershell(\.exe)?\s+.*(-enc|-w\s+hidden|-windowstyle\s+hidden).*(downloadstring|frombase64string|iex\s*\()|(mshta|regsvr32)(\.exe)?\s+.*(http://|https://)|ANTIRAT_SELFTEST))",
        std::regex::icase
    );

    for (const auto& rt : targets) {
        HKEY hKey = nullptr;
        if (RegOpenKeyExW(rt.hive, rt.subkey, 0, KEY_READ, &hKey) != ERROR_SUCCESS) continue;

        DWORD idx = 0;
        while (true) {
            wchar_t valName[512]{};
            DWORD valNameLen = 511;
            DWORD type = 0;
            BYTE dataBuf[4096]{};
            DWORD dataLen = sizeof(dataBuf) - sizeof(wchar_t);

            LONG st = RegEnumValueW(hKey, idx++, valName, &valNameLen, nullptr, &type, dataBuf, &dataLen);
            if (st != ERROR_SUCCESS) break;
            if (type != REG_SZ && type != REG_EXPAND_SZ) continue;

            std::wstring valData(reinterpret_cast<wchar_t*>(dataBuf));
            std::string valUtf8 = WideToUtf8(valData);
            std::string regTargetStr = WideToUtf8(rt.hive_name) + "\\" + WideToUtf8(rt.subkey) + "\\" + WideToUtf8(valName);

            if (std::regex_search(valUtf8, cmdSuspicious)) {
                Finding f;
                f.category = Category::REGISTRY_PERSIST;
                f.severity = Severity::HIGH;
                f.family = "RAT.Persistence.RegistryStager";
                f.target = regTargetStr;
                f.reason = "Скрытая команда запуска загрузчика RAT в автозагрузке: " + valUtf8;
                f.reg_hive = rt.hive_name;
                f.reg_subkey = rt.subkey;
                f.reg_value = valName;
                std::wstring exe = ExtractExecutableFromCommandW(valData);
                if (!exe.empty() && std::filesystem::exists(exe) && !IsVerifiedSystemBinary(exe)) {
                    f.file_path = exe;
                }
                out.push_back(std::move(f));
                continue;
            }

            std::wstring exePath = ExtractExecutableFromCommandW(valData);
            if (!exePath.empty() && std::filesystem::exists(exePath) && !IsVerifiedSystemBinary(exePath)) {
                PEAnalysis pe = AnalyzePEFile(exePath);
                bool isUnsigned = (pe.trust == TrustStatus::UNSIGNED || pe.trust == TrustStatus::INVALID_SIGNATURE);
                if (!isUnsigned) continue;

                if (auto stHit = StructuralRatDetector::AnalyzeFile(exePath); stHit.matched) {
                    Finding f;
                    f.category = Category::REGISTRY_PERSIST;
                    f.severity = Severity::CRITICAL;
                    f.family = stHit.family;
                    f.target = regTargetStr;
                    f.reason = "Автозагрузка запускает RAT (" + stHit.detail + "): " + WideToUtf8(exePath);
                    f.reg_hive = rt.hive_name;
                    f.reg_subkey = rt.subkey;
                    f.reg_value = valName;
                    f.file_path = exePath;
                    out.push_back(std::move(f));
                    continue;
                }

                auto yaraHits = yara_.ScanFile(exePath);
                if (!yaraHits.empty()) {
                    Finding f;
                    f.category = Category::REGISTRY_PERSIST;
                    f.severity = Severity::CRITICAL;
                    f.family = yaraHits[0].threat_name;
                    f.target = regTargetStr;
                    f.reason = "Автозагрузка запускает RAT (" + yaraHits[0].rule_name + "): " + WideToUtf8(exePath);
                    f.reg_hive = rt.hive_name;
                    f.reg_subkey = rt.subkey;
                    f.reg_value = valName;
                    f.file_path = exePath;
                    out.push_back(std::move(f));
                    continue;
                }

                std::wstring exeLow = ToLowerW(exePath);
                bool isWebRatExplorerDir = (exeLow.find(L"\\appdata\\local\\microsoft\\windows\\explorer\\") != std::wstring::npos);
                if (isWebRatExplorerDir || pe.has_koivm_section || pe.has_critical_proc_import) {
                    Finding f;
                    f.category = Category::REGISTRY_PERSIST;
                    f.severity = Severity::CRITICAL;
                    f.family = isWebRatExplorerDir ? "Windows.RAT.WebRAT_v2" : "RAT.Persistence.ProtectedImplant";
                    f.target = regTargetStr;
                    f.reason = "Вредоносный модуль в автозагрузке реестра: " + WideToUtf8(exePath);
                    f.reg_hive = rt.hive_name;
                    f.reg_subkey = rt.subkey;
                    f.reg_value = valName;
                    f.file_path = exePath;
                    out.push_back(std::move(f));
                }
            }
        }
        RegCloseKey(hKey);
    }
}

void PersistenceScanner::ScanWinlogonAndIFEO(std::vector<Finding>& out) const {
    const wchar_t* wlSubkey = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon";
    auto extractExtraShellExe = [&](const std::wstring& rawVal) -> std::wstring {
        size_t start = 0;
        while (start < rawVal.size()) {
            size_t comma = rawVal.find(L',', start);
            std::wstring seg = (comma == std::wstring::npos) ? rawVal.substr(start) : rawVal.substr(start, comma - start);
            std::wstring candidate = ExtractExecutableFromCommandW(seg);
            if (!candidate.empty() && std::filesystem::exists(candidate) && !IsVerifiedSystemBinary(candidate)) {
                return candidate;
            }
            if (comma == std::wstring::npos) break;
            start = comma + 1;
        }
        return {};
    };

    const struct {
        HKEY root;
        const wchar_t* name;
    } wlHives[] = {
        {HKEY_LOCAL_MACHINE, L"HKLM"},
        {HKEY_CURRENT_USER,  L"HKCU"}
    };

    for (const auto& hv : wlHives) {
        HKEY hWl = nullptr;
        if (RegOpenKeyExW(hv.root, wlSubkey, 0, KEY_READ | KEY_WOW64_64KEY, &hWl) != ERROR_SUCCESS) continue;

        wchar_t buf[2048]{};
        DWORD sz = sizeof(buf) - sizeof(wchar_t), vtype = 0;
        if (RegQueryValueExW(hWl, L"Shell", nullptr, &vtype, reinterpret_cast<LPBYTE>(buf), &sz) == ERROR_SUCCESS &&
            (vtype == REG_SZ || vtype == REG_EXPAND_SZ)) {
            std::wstring shellVal = ToLowerW(buf);
            if (shellVal != L"explorer.exe" && shellVal != L"c:\\windows\\explorer.exe" && !shellVal.empty()) {
                Finding f;
                f.category = Category::REGISTRY_PERSIST;
                f.severity = Severity::CRITICAL;
                f.family = "RAT.Winlogon.ShellHijack";
                f.target = WideToUtf8(hv.name) + "\\" + WideToUtf8(wlSubkey) + "\\Shell";
                f.reason = "Подмена системной оболочки Winlogon Shell: " + WideToUtf8(buf);
                f.reg_hive = hv.name;
                f.reg_subkey = wlSubkey;
                f.reg_value = L"Shell";
                f.reg_restore_default = (hv.root == HKEY_LOCAL_MACHINE) ? L"explorer.exe" : L"";
                std::wstring extra = extractExtraShellExe(buf);
                if (!extra.empty()) {
                    f.file_path = extra;
                }
                out.push_back(std::move(f));
            }
        }

        wchar_t ubuf[2048]{};
        DWORD usz = sizeof(ubuf) - sizeof(wchar_t), utype = 0;
        if (RegQueryValueExW(hWl, L"Userinit", nullptr, &utype, reinterpret_cast<LPBYTE>(ubuf), &usz) == ERROR_SUCCESS &&
            (utype == REG_SZ || utype == REG_EXPAND_SZ)) {
            std::wstring uval = ToLowerW(ubuf);
            while (!uval.empty() && (uval.back() == L' ' || uval.back() == L',')) uval.pop_back();
            if (uval != L"c:\\windows\\system32\\userinit.exe" && uval != L"userinit.exe" && !uval.empty()) {
                Finding f;
                f.category = Category::REGISTRY_PERSIST;
                f.severity = Severity::CRITICAL;
                f.family = "RAT.Winlogon.UserinitHijack";
                f.target = WideToUtf8(hv.name) + "\\" + WideToUtf8(wlSubkey) + "\\Userinit";
                f.reason = "Внедрение сторонней команды в Winlogon Userinit: " + WideToUtf8(ubuf);
                f.reg_hive = hv.name;
                f.reg_subkey = wlSubkey;
                f.reg_value = L"Userinit";
                f.reg_restore_default = (hv.root == HKEY_LOCAL_MACHINE) ? L"C:\\Windows\\system32\\userinit.exe," : L"";
                std::wstring extra = extractExtraShellExe(ubuf);
                if (!extra.empty()) {
                    f.file_path = extra;
                }
                out.push_back(std::move(f));
            }
        }

        for (const wchar_t* extraVal : {L"Taskman", L"AppSetup", L"GinaDLL", L"System"}) {
            wchar_t ebuf[2048]{};
            DWORD esz = sizeof(ebuf) - sizeof(wchar_t), etype = 0;
            if (RegQueryValueExW(hWl, extraVal, nullptr, &etype, reinterpret_cast<LPBYTE>(ebuf), &esz) == ERROR_SUCCESS &&
                (etype == REG_SZ || etype == REG_EXPAND_SZ)) {
                std::wstring ev = ToLowerW(ebuf);
                while (!ev.empty() && ev.back() == L' ') ev.pop_back();
                if (ev.empty()) continue;
                if (std::wstring(extraVal) == L"System" && (ev == L"lsass.exe" || ev == L"c:\\windows\\system32\\lsass.exe")) continue;
                std::wstring cand = ExtractExecutableFromCommandW(ebuf);
                if (cand.empty() || !IsVerifiedSystemBinary(cand)) {
                    Finding f;
                    f.category = Category::REGISTRY_PERSIST;
                    f.severity = Severity::CRITICAL;
                    f.family = "RAT.Winlogon." + WideToUtf8(extraVal) + "Hijack";
                    f.target = WideToUtf8(hv.name) + "\\" + WideToUtf8(wlSubkey) + "\\" + WideToUtf8(extraVal);
                    f.reason = "Обнаружен нестандартный модуль автозапуска Winlogon\\" + WideToUtf8(extraVal) + ": " + WideToUtf8(ebuf);
                    f.reg_hive = hv.name;
                    f.reg_subkey = wlSubkey;
                    f.reg_value = extraVal;
                    f.reg_restore_default = (std::wstring(extraVal) == L"System" && hv.root == HKEY_LOCAL_MACHINE) ? L"lsass.exe" : L"";
                    if (!cand.empty() && std::filesystem::exists(cand) && !IsVerifiedSystemBinary(cand)) {
                        f.file_path = cand;
                    }
                    out.push_back(std::move(f));
                }
            }
        }

        HKEY hNotify = nullptr;
        if (RegOpenKeyExW(hWl, L"Notify", 0, KEY_READ | KEY_WOW64_64KEY, &hNotify) == ERROR_SUCCESS) {
            wchar_t subName[256]{};
            for (DWORD ni = 0;; ++ni) {
                DWORD nlen = 256;
                if (RegEnumKeyExW(hNotify, ni, subName, &nlen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
                HKEY hItem = nullptr;
                if (RegOpenKeyExW(hNotify, subName, 0, KEY_READ | KEY_WOW64_64KEY, &hItem) == ERROR_SUCCESS) {
                    wchar_t dllBuf[1024]{};
                    DWORD dsz = sizeof(dllBuf) - sizeof(wchar_t), dtp = 0;
                    if (RegQueryValueExW(hItem, L"DllName", nullptr, &dtp, reinterpret_cast<LPBYTE>(dllBuf), &dsz) == ERROR_SUCCESS &&
                        (dtp == REG_SZ || dtp == REG_EXPAND_SZ)) {
                        std::wstring dllPath = ExpandEnvW(dllBuf);
                        if (!dllPath.empty() && dllPath.find(L'\\') == std::wstring::npos) {
                            wchar_t sysDir[MAX_PATH]{};
                            if (GetSystemDirectoryW(sysDir, MAX_PATH) > 0) {
                                dllPath = (std::filesystem::path(sysDir) / dllPath).wstring();
                            }
                        }
                        if (!dllPath.empty() && std::filesystem::exists(dllPath) && !IsVerifiedSystemBinary(dllPath)) {
                            Finding f;
                            f.category = Category::REGISTRY_PERSIST;
                            f.severity = Severity::CRITICAL;
                            f.family = "RAT.Winlogon.NotifyDll";
                            f.target = WideToUtf8(hv.name) + "\\" + WideToUtf8(wlSubkey) + "\\Notify\\" + WideToUtf8(subName);
                            f.reason = "Неподписанная DLL в Winlogon\\Notify: " + WideToUtf8(dllPath);
                            f.reg_hive = hv.name;
                            f.reg_subkey = std::wstring(wlSubkey) + L"\\Notify\\" + subName;
                            f.reg_delete_entire_key = true;
                            f.file_path = dllPath;
                            out.push_back(std::move(f));
                        }
                    }
                    RegCloseKey(hItem);
                }
            }
            RegCloseKey(hNotify);
        }
        RegCloseKey(hWl);
    }

    const wchar_t* winNtSub = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows";
    for (REGSAM wowFlag : {KEY_WOW64_64KEY, KEY_WOW64_32KEY}) {
        HKEY hWinNt = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, winNtSub, 0, KEY_READ | wowFlag, &hWinNt) == ERROR_SUCCESS) {
            wchar_t appInitBuf[2048]{};
            DWORD aiSz = sizeof(appInitBuf) - sizeof(wchar_t), aiType = 0;
            DWORD loadAi = 0, loadSz = sizeof(loadAi), loadType = 0;
            RegQueryValueExW(hWinNt, L"LoadAppInit_DLLs", nullptr, &loadType, reinterpret_cast<LPBYTE>(&loadAi), &loadSz);
            if (RegQueryValueExW(hWinNt, L"AppInit_DLLs", nullptr, &aiType, reinterpret_cast<LPBYTE>(appInitBuf), &aiSz) == ERROR_SUCCESS &&
                (aiType == REG_SZ || aiType == REG_EXPAND_SZ)) {
                std::wstring rawAi = ExpandEnvW(appInitBuf);
                size_t firstNonWs = rawAi.find_first_not_of(L" \t\r\n,;");
                if (firstNonWs != std::wstring::npos) {
                    std::wstring cand = ExtractExecutableFromCommandW(rawAi.substr(firstNonWs));
                    if (!cand.empty() && cand.find(L'\\') == std::wstring::npos) {
                        std::filesystem::path pSys = std::filesystem::path(L"C:\\Windows\\System32") / cand;
                        std::filesystem::path pWin = std::filesystem::path(L"C:\\Windows") / cand;
                        cand = std::filesystem::exists(pWin) ? pWin.wstring() : pSys.wstring();
                    }
                    bool existsOnDisk = !cand.empty() && std::filesystem::exists(cand);
                    TrustStatus tr = existsOnDisk ? VerifyFileTrust(cand) : TrustStatus::UNSIGNED;
                    bool isUnsigned = (tr == TrustStatus::UNSIGNED || tr == TrustStatus::INVALID_SIGNATURE);
                    StructuralHit stHit = existsOnDisk ? StructuralRatDetector::AnalyzeFile(cand) : StructuralHit{};
                    auto yHits = existsOnDisk ? yara_.ScanFile(cand, 16) : decltype(yara_.ScanFile(cand, 16)){};

                    if (stHit.matched || !yHits.empty() || (loadAi != 0 && isUnsigned)) {
                        Finding f;
                        f.category = Category::REGISTRY_PERSIST;
                        f.severity = Severity::CRITICAL;
                        f.family = stHit.matched ? stHit.family : (!yHits.empty() ? yHits[0].threat_name : "Windows.Rootkit.AppInit_DLL");
                        f.target = std::string(wowFlag == KEY_WOW64_32KEY ? "HKLM\\WOW6432\\" : "HKLM\\") + WideToUtf8(winNtSub) + "\\AppInit_DLLs";
                        f.reason = "Перехват пользовательских процессов через AppInit_DLLs (" + WideToUtf8(rawAi) + ")";
                        f.reg_hive = L"HKLM";
                        f.reg_subkey = winNtSub;
                        f.reg_value = L"AppInit_DLLs";
                        if (existsOnDisk && (!IsLegitWindowsSystemPath(cand) || isUnsigned)) {
                            f.file_path = cand;
                        }
                        out.push_back(std::move(f));
                    }
                }
            }
            RegCloseKey(hWinNt);
        }
    }

    static const wchar_t* guardedTools[] = {
        L"taskmgr.exe", L"regedit.exe", L"cmd.exe", L"powershell.exe",
        L"msconfig.exe", L"MsMpEng.exe", L"SecurityHealthSystray.exe", L"avp.exe",
        L"sethc.exe", L"utilman.exe", L"osk.exe", L"narrator.exe", L"magnify.exe",
        L"antirat.exe", L"antirat_ui.exe", L"antirat_gui.exe"
    };
    const std::wstring ifeoBase = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\";
    for (const wchar_t* tool : guardedTools) {
        std::wstring sub = ifeoBase + tool;
        HKEY hKey = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub.c_str(), 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
            wchar_t dbg[1024]{};
            DWORD sz = sizeof(dbg) - sizeof(wchar_t), dtype = 0;
            if (RegQueryValueExW(hKey, L"Debugger", nullptr, &dtype, reinterpret_cast<LPBYTE>(dbg), &sz) == ERROR_SUCCESS &&
                (dtype == REG_SZ || dtype == REG_EXPAND_SZ) && dbg[0] != L'\0') {
                Finding f;
                f.category = Category::REGISTRY_PERSIST;
                f.severity = Severity::CRITICAL;
                f.family = "RAT.IFEO_DebuggerHijack";
                f.target = "HKLM\\" + WideToUtf8(sub) + "\\Debugger";
                f.reason = "Перехват запуска " + WideToUtf8(tool) + " через ключ Debugger=" + WideToUtf8(dbg);
                f.reg_hive = L"HKLM";
                f.reg_subkey = sub;
                f.reg_value = L"Debugger";
                out.push_back(std::move(f));
            }
            RegCloseKey(hKey);
        }
    }

    HKEY hAe = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AeDebug",
                      0, KEY_READ | KEY_WOW64_64KEY, &hAe) == ERROR_SUCCESS) {
        wchar_t dbg[1024]{};
        DWORD sz = sizeof(dbg) - sizeof(wchar_t), dtype = 0;
        if (RegQueryValueExW(hAe, L"Debugger", nullptr, &dtype, reinterpret_cast<LPBYTE>(dbg), &sz) == ERROR_SUCCESS &&
            (dtype == REG_SZ || dtype == REG_EXPAND_SZ) && dbg[0] != L'\0') {
            std::wstring exe = ExtractExecutableFromCommandW(dbg);
            std::wstring lowCmd = ToLowerW(dbg);
            bool suspCmd = (lowCmd.find(L"powershell") != std::wstring::npos ||
                            lowCmd.find(L"mshta") != std::wstring::npos ||
                            lowCmd.find(L"wscript") != std::wstring::npos ||
                            lowCmd.find(L"cscript") != std::wstring::npos);
            if (suspCmd || (!exe.empty() && !IsVerifiedSystemBinary(exe) &&
                            IsUserWritableSuspiciousPath(exe))) {
                Finding f;
                f.category = Category::REGISTRY_PERSIST;
                f.severity = Severity::CRITICAL;
                f.family = "RAT.Persistence.AeDebugHijack";
                f.target = "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AeDebug\\Debugger";
                f.reason = "Перехват отладчика сбоев AeDebug: " + WideToUtf8(dbg);
                f.reg_hive = L"HKLM";
                f.reg_subkey = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AeDebug";
                f.reg_value = L"Debugger";
                if (!exe.empty() && std::filesystem::exists(exe)) f.file_path = exe;
                out.push_back(std::move(f));
            }
        }
        RegCloseKey(hAe);
    }

    HKEY hSpe = nullptr;
    const std::wstring speBase = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SilentProcessExit";
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, speBase.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &hSpe) == ERROR_SUCCESS) {
        wchar_t subApp[256]{};
        for (DWORD idx = 0;; ++idx) {
            DWORD nlen = 256;
            if (RegEnumKeyExW(hSpe, idx, subApp, &nlen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
            HKEY hItem = nullptr;
            if (RegOpenKeyExW(hSpe, subApp, 0, KEY_READ | KEY_WOW64_64KEY, &hItem) == ERROR_SUCCESS) {
                wchar_t mon[1024]{};
                DWORD msz = sizeof(mon) - sizeof(wchar_t), tp = 0;
                if (RegQueryValueExW(hItem, L"MonitorProcess", nullptr, &tp, reinterpret_cast<LPBYTE>(mon), &msz) == ERROR_SUCCESS &&
                    (tp == REG_SZ || tp == REG_EXPAND_SZ) && mon[0] != L'\0') {
                    std::wstring exe = ExtractExecutableFromCommandW(mon);
                    if (exe.empty() || !IsVerifiedSystemBinary(exe)) {
                        Finding f;
                        f.category = Category::REGISTRY_PERSIST;
                        f.severity = Severity::HIGH;
                        f.family = "RAT.Persistence.SilentProcessExit";
                        f.target = "HKLM\\" + WideToUtf8(speBase) + "\\" + WideToUtf8(subApp) + "\\MonitorProcess";
                        f.reason = "Автозапуск через SilentProcessExit при закрытии " + WideToUtf8(subApp) + ": " + WideToUtf8(mon);
                        f.reg_hive = L"HKLM";
                        f.reg_subkey = speBase + L"\\" + subApp;
                        f.reg_value = L"MonitorProcess";
                        f.reg_delete_entire_key = true;
                        if (!exe.empty() && std::filesystem::exists(exe)) f.file_path = exe;
                        out.push_back(std::move(f));
                    }
                }
                RegCloseKey(hItem);
            }
        }
        RegCloseKey(hSpe);
    }

    HKEY hDesk = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Control Panel\\Desktop", 0, KEY_READ, &hDesk) == ERROR_SUCCESS) {
        wchar_t scr[1024]{};
        DWORD ssz = sizeof(scr) - sizeof(wchar_t), tp = 0;
        if (RegQueryValueExW(hDesk, L"SCRNSAVE.EXE", nullptr, &tp, reinterpret_cast<LPBYTE>(scr), &ssz) == ERROR_SUCCESS &&
            (tp == REG_SZ || tp == REG_EXPAND_SZ) && scr[0] != L'\0') {
            std::wstring exe = ExtractExecutableFromCommandW(scr);
            if (!exe.empty() && std::filesystem::exists(exe) &&
                (IsUserWritableSuspiciousPath(exe) || !IsVerifiedSystemBinary(exe))) {
                Finding f;
                f.category = Category::REGISTRY_PERSIST;
                f.severity = Severity::HIGH;
                f.family = "RAT.Persistence.ScreensaverHijack";
                f.target = "HKCU\\Control Panel\\Desktop\\SCRNSAVE.EXE";
                f.reason = "Неподписанный файл в качестве заставки экрана SCRNSAVE.EXE: " + WideToUtf8(exe);
                f.reg_hive = L"HKCU";
                f.reg_subkey = L"Control Panel\\Desktop";
                f.reg_value = L"SCRNSAVE.EXE";
                f.file_path = exe;
                out.push_back(std::move(f));
            }
        }
        RegCloseKey(hDesk);
    }
}

void PersistenceScanner::ScanComAndUacBypassHijacks(std::vector<Finding>& out) const {
    struct UacKey { const wchar_t* tree_root; const wchar_t* cmd_subkey; const char* desc; };
    static const UacKey uacTargets[] = {
        {L"Software\\Classes\\ms-settings", L"Software\\Classes\\ms-settings\\Shell\\Open\\command", "fodhelper/computerdefaults UAC Bypass"},
        {L"Software\\Classes\\mscfile", L"Software\\Classes\\mscfile\\shell\\open\\command", "eventvwr/CompMgmtLauncher UAC Bypass"},
        {L"Software\\Classes\\Launcher.SystemSettings", L"Software\\Classes\\Launcher.SystemSettings\\Shell\\Open\\Command", "SystemSettings UAC Bypass"}
    };

    for (const auto& uk : uacTargets) {
        HKEY hKey = nullptr;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, uk.cmd_subkey, 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
            wchar_t cmdBuf[2048]{};
            DWORD sz = sizeof(cmdBuf) - sizeof(wchar_t), vtype = 0;
            if (RegQueryValueExW(hKey, nullptr, nullptr, &vtype, reinterpret_cast<LPBYTE>(cmdBuf), &sz) == ERROR_SUCCESS &&
                (vtype == REG_SZ || vtype == REG_EXPAND_SZ) && cmdBuf[0] != L'\0') {
                Finding f;
                f.category = Category::COM_UAC_HIJACK;
                f.severity = Severity::CRITICAL;
                f.family = "RAT.UACBypass_RegistryHijack";
                f.target = "HKCU\\" + WideToUtf8(uk.cmd_subkey);
                f.reason = std::string("Обнаружен перехват обхода UAC (") + uk.desc + "): " + WideToUtf8(cmdBuf);
                f.reg_hive = L"HKCU";
                f.reg_subkey = uk.tree_root;
                f.reg_delete_entire_key = true;
                std::wstring exe = ExtractExecutableFromCommandW(cmdBuf);
                if (!exe.empty() && std::filesystem::exists(exe) && !IsVerifiedSystemBinary(exe)) {
                    f.file_path = exe;
                }
                out.push_back(std::move(f));
            }
            RegCloseKey(hKey);
        }
    }

    HKEY hEnv = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Environment", 0, KEY_READ, &hEnv) == ERROR_SUCCESS) {
        wchar_t wdir[1024]{};
        DWORD sz = sizeof(wdir) - sizeof(wchar_t), vtype = 0;
        if (RegQueryValueExW(hEnv, L"windir", nullptr, &vtype, reinterpret_cast<LPBYTE>(wdir), &sz) == ERROR_SUCCESS &&
            (vtype == REG_SZ || vtype == REG_EXPAND_SZ) && wdir[0] != L'\0' && ToLowerW(wdir) != L"c:\\windows") {
            Finding f;
            f.category = Category::COM_UAC_HIJACK;
            f.severity = Severity::CRITICAL;
            f.family = "RAT.SilentCleanup_UACBypass";
            f.target = "HKCU\\Environment\\windir";
            f.reason = "Подмена переменной HKCU\\Environment\\windir (обход UAC через SilentCleanup): " + WideToUtf8(wdir);
            f.reg_hive = L"HKCU";
            f.reg_subkey = L"Environment";
            f.reg_value = L"windir";
            out.push_back(std::move(f));
        }
        RegCloseKey(hEnv);
    }

    const wchar_t* clsidRoot = L"Software\\Classes\\CLSID";
    HKEY hClsid = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, clsidRoot, 0, KEY_READ, &hClsid) == ERROR_SUCCESS) {
        DWORD idx = 0;
        wchar_t guidBuf[128]{};
        DWORD guidLen = 127;
        while (RegEnumKeyExW(hClsid, idx++, guidBuf, &guidLen, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
            std::wstring guidStr(guidBuf, guidLen);
            guidLen = 127;

            for (const wchar_t* srvKind : {L"InprocServer32", L"LocalServer32"}) {
                std::wstring sub = std::wstring(clsidRoot) + L"\\" + guidStr + L"\\" + srvKind;
                HKEY hSrv = nullptr;
                if (RegOpenKeyExW(HKEY_CURRENT_USER, sub.c_str(), 0, KEY_READ, &hSrv) == ERROR_SUCCESS) {
                    wchar_t targetBuf[2048]{};
                    DWORD tsz = sizeof(targetBuf) - sizeof(wchar_t), vtype = 0;
                    if (RegQueryValueExW(hSrv, nullptr, nullptr, &vtype, reinterpret_cast<LPBYTE>(targetBuf), &tsz) == ERROR_SUCCESS &&
                        (vtype == REG_SZ || vtype == REG_EXPAND_SZ)) {
                        std::wstring bin = ExtractExecutableFromCommandW(targetBuf);
                        if (!bin.empty() && IsUserWritableSuspiciousPath(bin) && std::filesystem::exists(bin)) {
                            std::wstring binLow = ToLowerW(bin);
                            bool inTempOrExplorer = (binLow.find(L"\\appdata\\local\\temp\\") != std::wstring::npos ||
                                                     binLow.find(L"c:\\windows\\temp\\") != std::wstring::npos ||
                                                     binLow.find(L"\\appdata\\local\\microsoft\\windows\\explorer\\") != std::wstring::npos);
                            auto yHits = yara_.ScanFile(bin);
                            auto stHit = StructuralRatDetector::AnalyzeFile(bin);
                            PEAnalysis pe = AnalyzePEFile(bin);
                            bool isUnsigned = (pe.trust == TrustStatus::UNSIGNED || pe.trust == TrustStatus::INVALID_SIGNATURE);
                            if (!yHits.empty() || stHit.matched || (isUnsigned && (inTempOrExplorer || pe.has_koivm_section))) {
                                Finding f;
                                f.category = Category::COM_UAC_HIJACK;
                                f.severity = Severity::CRITICAL;
                                f.family = !yHits.empty() ? yHits[0].threat_name : (stHit.matched ? stHit.family : "RAT.COM_CLSID_Hijack");
                                f.target = "HKCU\\" + WideToUtf8(sub) + " -> " + WideToUtf8(bin);
                                f.reason = "Перехват системного COM-объекта CLSID вредоносным модулем";
                                f.reg_hive = L"HKCU";
                                f.reg_subkey = std::wstring(clsidRoot) + L"\\" + guidStr;
                                f.reg_delete_entire_key = true;
                                f.file_path = bin;
                                out.push_back(std::move(f));
                            }
                        }
                    }
                    RegCloseKey(hSrv);
                }
            }
        }
        RegCloseKey(hClsid);
    }
}

void PersistenceScanner::ScanWebRatAndLiberiumFootprints(std::vector<Finding>& out) const {
    std::filesystem::path explorerCacheDir = ExpandEnvW(L"%LOCALAPPDATA%\\Microsoft\\Windows\\Explorer");
    std::error_code ec;
    if (std::filesystem::exists(explorerCacheDir, ec)) {
        for (const auto& entry : std::filesystem::directory_iterator(explorerCacheDir, ec)) {
            if (!entry.is_regular_file(ec)) continue;
            std::wstring ext = ToLowerW(entry.path().extension().wstring());
            if (ext == L".exe" || ext == L".dll" || ext == L".scr") {
                DWORD attrs = GetFileAttributesW(entry.path().c_str());
                bool hiddenSys = (attrs != INVALID_FILE_ATTRIBUTES) &&
                                 ((attrs & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM)) != 0);
                Finding f;
                f.category = Category::STARTUP_FILE;
                f.severity = Severity::CRITICAL;
                f.family = "Windows.RAT.WebRAT_v2";
                f.target = WideToUtf8(entry.path().wstring());
                f.reason = std::string("Исполняемый файл в системном кэше иконок Explorer (точка установки WebRAT v2.0.0") +
                           (hiddenSys ? ", атрибуты HIDDEN+SYSTEM)" : ")");
                f.file_path = entry.path().wstring();
                out.push_back(std::move(f));
            }
        }
    }

    std::filesystem::path tempDir = ExpandEnvW(L"%TEMP%");
    if (std::filesystem::exists(tempDir, ec)) {
        std::filesystem::path wrLog = tempDir / XOR_W(L"wruntime.log");
        bool hasWebRatLog = std::filesystem::exists(wrLog, ec);
        if (hasWebRatLog) {
            std::ifstream lf(wrLog);
            std::string firstLine;
            std::getline(lf, firstLine);
            Finding f;
            f.category = Category::RAT_STAGING_ARTIFACT;
            f.severity = Severity::CRITICAL;
            f.family = "Windows.RAT.WebRAT_v2";
            f.target = WideToUtf8(wrLog.wstring());
            f.reason = "Обнаружен лог импланта WebRAT v2.0.0: " + firstLine.substr(0, 140);
            f.file_path = wrLog.wstring();
            out.push_back(std::move(f));
        }

        for (const auto& entry : std::filesystem::directory_iterator(tempDir, ec)) {
            if (!entry.is_regular_file(ec)) continue;
            std::wstring fnLow = ToLowerW(entry.path().filename().wstring());
            bool matchArtifact = false;
            std::string artDesc;

            if (fnLow == XOR_W(L"wrabe_active.json") || (fnLow.rfind(XOR_W(L"abe_payload"), 0) == 0 && fnLow.ends_with(L".dll"))) {
                matchArtifact = true;
                artDesc = "Модуль инжекта для обхода Chrome App-Bound Encryption (WebRAT v2.0.0)";
            } else if (fnLow.rfind(L"webr_", 0) == 0 && fnLow.ends_with(L"_astl")) {
                matchArtifact = true;
                artDesc = "Маркер стиллера WebRAT v2.0.0 (*_astl)";
            } else if (fnLow == L"kl.dat" && hasWebRatLog) {
                matchArtifact = true;
                artDesc = "Файл перехваченных нажатий кейлоггера WebRAT (kl.dat)";
            }

            if (matchArtifact) {
                Finding f;
                f.category = Category::RAT_STAGING_ARTIFACT;
                f.severity = Severity::HIGH;
                f.family = "Windows.RAT.WebRAT_v2";
                f.target = WideToUtf8(entry.path().wstring());
                f.reason = artDesc;
                f.file_path = entry.path().wstring();
                out.push_back(std::move(f));
            }
        }
    }

    const wchar_t* crashSubkey = L"SOFTWARE\\Google\\CrashReports";
    for (auto [hive, hName] : {std::pair{HKEY_LOCAL_MACHINE, L"HKLM"}, std::pair{HKEY_CURRENT_USER, L"HKCU"}}) {
        HKEY hKey = nullptr;
        if (RegOpenKeyExW(hive, crashSubkey, 0, KEY_READ | KEY_WOW64_64KEY, &hKey) == ERROR_SUCCESS) {
            DWORD idx = 0;
            while (true) {
                wchar_t vName[256]{};
                DWORD vLen = 255, type = 0;
                BYTE prefixBuf[32]{};
                DWORD pLen = sizeof(prefixBuf) - 2;
                LONG st = RegEnumValueW(hKey, idx++, vName, &vLen, nullptr, &type, prefixBuf, &pLen);
                if (st != ERROR_SUCCESS && st != ERROR_MORE_DATA) break;
                if (type != REG_SZ) continue;

                std::wstring vn(vName, vLen);
                if ((vn.rfind(L"ao", 0) == 0 || vn.rfind(L"oa", 0) == 0) &&
                    prefixBuf[0] == 'D' && prefixBuf[1] == 0 && prefixBuf[2] == 'x' && prefixBuf[3] == 0) {
                    Finding f;
                    f.category = Category::REGISTRY_PERSIST;
                    f.severity = Severity::CRITICAL;
                    f.family = "Windows.RAT.Liberium_Intelix";
                    f.target = WideToUtf8(hName) + "\\" + WideToUtf8(crashSubkey) + "\\" + WideToUtf8(vn);
                    f.reason = "Бесфайловый .NET плагин RAT (Liberium/Intelix), зашифрованный XOR(66)+Base64 в Google\\CrashReports";
                    f.reg_hive = hName;
                    f.reg_subkey = crashSubkey;
                    f.reg_value = vn;
                    out.push_back(std::move(f));
                }
            }
            RegCloseKey(hKey);
        }
    }

    const wchar_t* gogoSubkey = L"Software\\gogoduck";
    for (auto [hive, hName] : {std::pair{HKEY_CURRENT_USER, L"HKCU"}, std::pair{HKEY_LOCAL_MACHINE, L"HKLM"}}) {
        HKEY hGogo = nullptr;
        if (RegOpenKeyExW(hive, gogoSubkey, 0, KEY_READ | KEY_WOW64_64KEY, &hGogo) == ERROR_SUCCESS) {
            RegCloseKey(hGogo);
            Finding f;
            f.category = Category::REGISTRY_PERSIST;
            f.severity = Severity::CRITICAL;
            f.family = "Windows.RAT.Liberium";
            f.target = WideToUtf8(hName) + "\\" + WideToUtf8(gogoSubkey);
            f.reason = "Ветка конфигурации и хранения состояния импланта Liberium RAT (Software\\gogoduck)";
            f.reg_hive = hName;
            f.reg_subkey = gogoSubkey;
            f.reg_delete_entire_key = true;
            out.push_back(std::move(f));
        }
    }

    std::filesystem::path winRoot = L"C:\\Windows";
    if (std::filesystem::exists(winRoot, ec)) {
        for (const auto& entry : std::filesystem::directory_iterator(winRoot, ec)) {
            if (entry.is_regular_file(ec)) {
                std::wstring ext = ToLowerW(entry.path().extension().wstring());
                if (ext != L".dll" && ext != L".exe" && ext != L".scr") continue;
                if (IsLegitWindowsSystemPath(entry.path().wstring())) continue;
                TrustStatus tr = VerifyFileTrust(entry.path().wstring());
                if (tr == TrustStatus::TRUSTED_MICROSOFT || tr == TrustStatus::TRUSTED_THIRD_PARTY) continue;
                auto stHit = StructuralRatDetector::AnalyzeFile(entry.path());
                auto yHits = yara_.ScanFile(entry.path(), 16);
                std::wstring fnLow = ToLowerW(entry.path().filename().wstring());
                if (stHit.matched || !yHits.empty() || fnLow.rfind(L"xdwd", 0) == 0 || fnLow.rfind(L"$77", 0) == 0) {
                    Finding f;
                    f.category = Category::STARTUP_FILE;
                    f.severity = Severity::CRITICAL;
                    f.family = stHit.matched ? stHit.family : (!yHits.empty() ? yHits[0].threat_name : "Windows.Rootkit.Liberium_r77");
                    f.target = WideToUtf8(entry.path().wstring());
                    f.reason = stHit.matched ? stHit.detail : "Вредоносный модуль RAT / руткита в корневом каталоге C:\\Windows";
                    f.file_path = entry.path().wstring();
                    out.push_back(std::move(f));
                }
            } else if (entry.is_directory(ec)) {
                std::wstring dLow = ToLowerW(entry.path().filename().wstring());
                bool isSpoofSysDir = (dLow != L"system32" && dLow != L"syswow64" &&
                                      (dLow.rfind(L"xdwd", 0) == 0 || dLow.rfind(L"$77", 0) == 0 ||
                                       dLow.find(L"system32") != std::wstring::npos ||
                                       dLow.find(L"syswow64") != std::wstring::npos));
                if (!isSpoofSysDir) continue;
                for (const auto& sub : std::filesystem::directory_iterator(entry.path(), ec)) {
                    if (!sub.is_regular_file(ec)) continue;
                    std::wstring ext = ToLowerW(sub.path().extension().wstring());
                    if (ext != L".exe" && ext != L".dll" && ext != L".scr") continue;
                    TrustStatus tr = VerifyFileTrust(sub.path().wstring());
                    if (tr == TrustStatus::TRUSTED_MICROSOFT || tr == TrustStatus::TRUSTED_THIRD_PARTY) continue;
                    auto stHit = StructuralRatDetector::AnalyzeFile(sub.path());
                    auto yHits = yara_.ScanFile(sub.path(), 24);
                    Finding f;
                    f.category = Category::STARTUP_FILE;
                    f.severity = Severity::CRITICAL;
                    f.family = stHit.matched ? stHit.family : (!yHits.empty() ? yHits[0].threat_name : "Windows.RAT.Liberium");
                    f.target = WideToUtf8(sub.path().wstring());
                    f.reason = stHit.matched ? stHit.detail : "Маскировка импланта RAT под системный каталог Windows (" + WideToUtf8(entry.path().filename().wstring()) + ")";
                    f.file_path = sub.path().wstring();
                    out.push_back(std::move(f));
                }
            }
        }
    }

    for (const wchar_t* sysSub : {L"C:\\Windows\\System32", L"C:\\Windows\\SysWOW64"}) {
        std::filesystem::path sysDir(sysSub);
        if (!std::filesystem::exists(sysDir, ec)) continue;
        for (const auto& entry : std::filesystem::directory_iterator(sysDir, ec)) {
            if (!entry.is_regular_file(ec)) continue;
            std::wstring ext = ToLowerW(entry.path().extension().wstring());
            if (ext != L".exe" && ext != L".scr") continue;
            auto fsz = entry.file_size(ec);
            if (ec || fsz < 64 || fsz > 24ULL * 1024 * 1024) continue;
            std::wstring fullW = entry.path().wstring();
            if (IsOwnedByTrustedInstaller(fullW)) continue;
            if (IsVerifiedSystemBinary(fullW)) continue;

            auto stHit = StructuralRatDetector::AnalyzeFile(entry.path());
            auto yHits = yara_.ScanFile(entry.path(), 24);
            if (stHit.matched || !yHits.empty()) {
                Finding f;
                f.category = stHit.matched ? Category::STRUCTURAL_INVARIANT : Category::YARA_MATCH;
                f.severity = Severity::CRITICAL;
                f.family = stHit.matched ? stHit.family : yHits[0].threat_name;
                f.target = WideToUtf8(fullW);
                f.reason = stHit.matched ? stHit.detail : ("Вредоносный имплант RAT внутри системного каталога (" + yHits[0].rule_name + ")");
                f.file_path = fullW;
                out.push_back(std::move(f));
            }
        }
    }

    std::filesystem::path etcDir = L"C:\\Windows\\System32\\drivers\\etc";
    if (std::filesystem::exists(etcDir, ec)) {
        for (auto it = std::filesystem::recursive_directory_iterator(
                 etcDir, std::filesystem::directory_options::skip_permission_denied, ec);
             it != std::filesystem::recursive_directory_iterator(); it.increment(ec)) {
            if (!it->is_regular_file(ec)) continue;
            std::wstring ext = ToLowerW(it->path().extension().wstring());
            if (ext == L".exe" || ext == L".dll" || ext == L".scr") {
                Finding f;
                f.category = Category::STARTUP_FILE;
                f.severity = Severity::CRITICAL;
                f.family = "RAT.DriversEtc_HiddenDrop";
                f.target = WideToUtf8(it->path().wstring());
                f.reason = "Исполняемый файл внутри System32\\drivers\\etc";
                f.file_path = it->path().wstring();
                out.push_back(std::move(f));
            }
        }
    }
}

void PersistenceScanner::ScanWmiRatSubscriptions(std::vector<Finding>& out) const {
    HRESULT hrInit = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    bool needUninit = SUCCEEDED(hrInit);
    CoInitializeSecurity(nullptr, -1, nullptr, nullptr, RPC_C_AUTHN_LEVEL_DEFAULT,
                         RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE, nullptr);

    IWbemLocator* pLoc = nullptr;
    if (FAILED(CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER,
                                IID_IWbemLocator, reinterpret_cast<void**>(&pLoc))) || !pLoc) {
        if (needUninit) CoUninitialize();
        return;
    }

    IWbemServices* pSvc = nullptr;
    BSTR ns = SysAllocString(L"ROOT\\subscription");
    HRESULT hr = pLoc->ConnectServer(ns, nullptr, nullptr, nullptr, 0, nullptr, nullptr, &pSvc);
    SysFreeString(ns);

    if (SUCCEEDED(hr) && pSvc) {
        CoSetProxyBlanket(pSvc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
                          RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);

        BSTR wql = SysAllocString(L"WQL");
        for (const wchar_t* cls : {L"SELECT * FROM CommandLineEventConsumer", L"SELECT * FROM ActiveScriptEventConsumer"}) {
            IEnumWbemClassObject* pEnum = nullptr;
            BSTR query = SysAllocString(cls);
            if (SUCCEEDED(pSvc->ExecQuery(wql, query, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, &pEnum)) && pEnum) {
                IWbemClassObject* pObj = nullptr;
                ULONG uRet = 0;
                while (pEnum->Next(3000, 1, &pObj, &uRet) == S_OK && uRet == 1) {
                    std::wstring name = GetWmiPropStr(pObj, L"Name");
                    std::wstring relPath = GetWmiPropStr(pObj, L"__RELPATH");
                    std::wstring cmd = GetWmiPropStr(pObj, L"CommandLineTemplate");
                    if (cmd.empty()) cmd = GetWmiPropStr(pObj, L"ExecutablePath");
                    if (cmd.empty()) cmd = GetWmiPropStr(pObj, L"ScriptText");

                    if (ToLowerW(name) != L"bvtconsumer" && !cmd.empty()) {
                        Finding f;
                        f.category = Category::WMI_SUBSCRIPTION;
                        f.severity = Severity::CRITICAL;
                        f.family = "RAT.WMI_PermanentEventSubscription";
                        f.target = "WMI ROOT\\subscription\\" + WideToUtf8(relPath);
                        f.reason = "Постоянная WMI-подписка автозапуска RAT: " + WideToUtf8(cmd).substr(0, 160);
                        f.wmi_object_path = relPath;
                        std::wstring exe = ExtractExecutableFromCommandW(cmd);
                        if (!exe.empty() && std::filesystem::exists(exe) && !IsVerifiedSystemBinary(exe)) {
                            f.file_path = exe;
                        }
                        out.push_back(std::move(f));
                    }
                    pObj->Release();
                }
                pEnum->Release();
            }
            SysFreeString(query);
        }
        SysFreeString(wql);
        pSvc->Release();
    }

    pLoc->Release();
    if (needUninit) CoUninitialize();
}

void PersistenceScanner::ScanDefenderTampering(std::vector<Finding>& out) const {
    struct ExclKey { const wchar_t* subkey; const wchar_t* kind; };
    static const ExclKey keys[] = {
        {L"SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths", L"Path"},
        {L"SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Processes", L"Process"},
        {L"SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Extensions", L"Extension"},
        {L"SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Exclusions\\Paths", L"Path"},
        {L"SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Exclusions\\Processes", L"Process"},
        {L"SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Exclusions\\Extensions", L"Extension"}
    };

    static const std::set<std::wstring> badExts = {
        L".exe", L"exe", L".dll", L"dll", L".vbs", L"vbs", L".scr", L"scr", L".hta", L"hta"
    };

    for (const auto& ek : keys) {
        HKEY hKey = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, ek.subkey, 0, KEY_READ, &hKey) != ERROR_SUCCESS) continue;

        DWORD idx = 0;
        while (true) {
            wchar_t valName[1024]{};
            DWORD valNameLen = 1023;
            if (RegEnumValueW(hKey, idx++, valName, &valNameLen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) {
                break;
            }
            std::wstring vStr(valName, valNameLen);
            std::wstring expanded = ExpandEnvW(vStr);
            std::wstring vLow = ToLowerW(expanded);
            std::wstring kind(ek.kind);

            bool maliciousExcl = false;
            std::string reason;
            std::string fam = "RAT.DefenderExclusionBypass";

            if (kind == L"Extension" && badExts.count(vLow) > 0) {
                maliciousExcl = true;
                reason = "Глобальное исключение Windows Defender на исполняемое расширение (" + WideToUtf8(vStr) + ")";
            } else if ((kind == L"Path" || kind == L"Process") && std::filesystem::is_regular_file(expanded)) {
                auto yHits = yara_.ScanFile(expanded);
                auto stHit = StructuralRatDetector::AnalyzeFile(expanded);
                if (!yHits.empty() || stHit.matched) {
                    maliciousExcl = true;
                    fam = !yHits.empty() ? yHits[0].threat_name : stHit.family;
                    reason = "Файл RAT добавлен в исключения антивируса (" + (!yHits.empty() ? yHits[0].rule_name : stHit.family) + ")";
                }
            }

            if (maliciousExcl) {
                Finding f;
                f.category = Category::DEFENDER_TAMPER;
                f.severity = Severity::CRITICAL;
                f.family = fam;
                f.target = "HKLM\\" + WideToUtf8(ek.subkey) + " -> " + WideToUtf8(vStr);
                f.reason = reason;
                f.reg_hive = L"HKLM";
                f.reg_subkey = ek.subkey;
                f.reg_value = vStr;
                f.defender_excl_kind = kind;
                f.defender_excl_val = vStr;
                if (std::filesystem::is_regular_file(expanded) && !IsVerifiedSystemBinary(expanded)) {
                    f.file_path = expanded;
                }
                out.push_back(std::move(f));
            }
        }
        RegCloseKey(hKey);
    }
}

void PersistenceScanner::ScanWindowsServices(std::vector<Finding>& out) const {
    SC_HANDLE hSCM = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);
    if (!hSCM) return;

    DWORD bytesNeeded = 0, servicesReturned = 0, resumeHandle = 0;
    EnumServicesStatusExW(hSCM, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                          nullptr, 0, &bytesNeeded, &servicesReturned, &resumeHandle, nullptr);
    if (bytesNeeded == 0) {
        CloseServiceHandle(hSCM);
        return;
    }

    std::vector<uint8_t> buf(bytesNeeded);
    resumeHandle = 0;
    if (!EnumServicesStatusExW(hSCM, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                               buf.data(), (DWORD)buf.size(), &bytesNeeded, &servicesReturned, &resumeHandle, nullptr)) {
        CloseServiceHandle(hSCM);
        return;
    }

    auto* services = reinterpret_cast<const ENUM_SERVICE_STATUS_PROCESSW*>(buf.data());
    for (DWORD i = 0; i < servicesReturned; ++i) {
        SC_HANDLE hSvc = OpenServiceW(hSCM, services[i].lpServiceName, SERVICE_QUERY_CONFIG);
        if (!hSvc) continue;

        DWORD cfgBytes = 0;
        QueryServiceConfigW(hSvc, nullptr, 0, &cfgBytes);
        if (cfgBytes > 0 && cfgBytes < 65536) {
            std::vector<uint8_t> cfgBuf(cfgBytes);
            auto* cfg = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(cfgBuf.data());
            if (QueryServiceConfigW(hSvc, cfg, cfgBytes, &cfgBytes) && cfg->lpBinaryPathName) {
                std::wstring binCmd = cfg->lpBinaryPathName;
                std::wstring exe = ExtractExecutableFromCommandW(binCmd);

                if (!exe.empty() && std::filesystem::exists(exe) && !IsVerifiedSystemBinary(exe)) {
                    std::wstring exeLow = ToLowerW(exe);
                    bool inTempOrExplorer = (exeLow.find(L"\\appdata\\local\\temp\\") != std::wstring::npos ||
                                             exeLow.find(L"c:\\windows\\temp\\") != std::wstring::npos ||
                                             exeLow.find(L"\\appdata\\local\\microsoft\\windows\\explorer\\") != std::wstring::npos);
                    auto yHits = yara_.ScanFile(exe);
                    auto stHit = StructuralRatDetector::AnalyzeFile(exe);
                    PEAnalysis pe = AnalyzePEFile(exe);
                    bool isUnsigned = (pe.trust == TrustStatus::UNSIGNED || pe.trust == TrustStatus::INVALID_SIGNATURE);

                    if (!yHits.empty() || stHit.matched || (isUnsigned && (inTempOrExplorer || pe.has_koivm_section || pe.has_critical_proc_import))) {
                        Finding f;
                        f.category = Category::SERVICE_PERSIST;
                        f.severity = Severity::CRITICAL;
                        f.family = !yHits.empty() ? yHits[0].threat_name : (stHit.matched ? stHit.family : "RAT.MaliciousWindowsService");
                        f.target = "Service: " + WideToUtf8(services[i].lpServiceName) + " -> " + WideToUtf8(exe);
                        f.reason = !yHits.empty()
                            ? ("Служба запускает RAT (" + yHits[0].rule_name + ")")
                            : (stHit.matched ? stHit.detail : "Служба Windows запускает вредоносный модуль из временной папки");
                        f.service_name = services[i].lpServiceName;
                        f.pid = services[i].ServiceStatusProcess.dwProcessId;
                        f.file_path = exe;
                        out.push_back(std::move(f));
                    }
                }
            }
        }
        CloseServiceHandle(hSvc);
    }

    CloseServiceHandle(hSCM);
}

void PersistenceScanner::ScanScheduledTasksXml(std::vector<Finding>& out) const {
    std::filesystem::path tasksRoot = L"C:\\Windows\\System32\\Tasks";
    if (!std::filesystem::exists(tasksRoot)) return;

    std::error_code ec;
    for (auto it = std::filesystem::recursive_directory_iterator(
             tasksRoot, std::filesystem::directory_options::skip_permission_denied, ec);
         it != std::filesystem::recursive_directory_iterator(); it.increment(ec)) {
        if (!it->is_regular_file(ec)) continue;

        std::wstring relPath = it->path().wstring().substr(tasksRoot.wstring().size());
        std::wstring relLow = ToLowerW(relPath);

        std::wstring xml = ReadTextFileAutoEncoding(it->path());
        if (xml.empty()) continue;

        std::wstring cmd = ExpandEnvW(ExtractXmlTagW(xml, L"Command"));
        if (cmd.empty()) continue;
        std::wstring args = ExpandEnvW(ExtractXmlTagW(xml, L"Arguments"));
        std::wstring interval = ExtractXmlTagW(xml, L"Interval");

        std::wstring fullCmd = cmd + (args.empty() ? L"" : (L" " + args));
        std::wstring exe = ExtractExecutableFromCommandW(cmd);
        std::wstring exeLow = ToLowerW(exe);
        std::string fullUtf8 = WideToUtf8(fullCmd);

        bool inTempDir = (exeLow.find(L"\\appdata\\local\\temp\\") != std::wstring::npos ||
                          exeLow.find(L"c:\\windows\\temp\\") != std::wstring::npos ||
                          exeLow.find(L"c:\\temp\\") != std::wstring::npos);
        bool inRoamingOrPublic = (exeLow.find(L"\\appdata\\roaming\\") != std::wstring::npos ||
                                  exeLow.find(L"\\users\\public\\") != std::wstring::npos);
        bool inWebRatExplorer = (exeLow.find(L"\\appdata\\local\\microsoft\\windows\\explorer\\") != std::wstring::npos);

        bool isFakeUpdaterName = (relLow.find(L"googleupdate") != std::wstring::npos ||
                                  relLow.find(L"braveupdate") != std::wstring::npos ||
                                  relLow.find(L"edgeupdate") != std::wstring::npos);

        if (isFakeUpdaterName && (inTempDir || inRoamingOrPublic || inWebRatExplorer)) {
            Finding f;
            f.category = Category::SCHEDULED_TASK;
            f.severity = Severity::CRITICAL;
            f.family = "RAT.Rosen.FakeUpdaterTask";
            f.target = "Task: " + WideToUtf8(relPath);
            f.reason = "Задача маскируется под обновление браузера и запускает файл из временной папки: " + fullUtf8;
            f.task_name = relPath;
            if (!exe.empty() && std::filesystem::exists(exe) && !IsVerifiedSystemBinary(exe)) f.file_path = exe;
            out.push_back(std::move(f));
            continue;
        }

        if (!exe.empty() && !IsOwnExecutableFile(exe) && std::filesystem::exists(exe) && !IsVerifiedSystemBinary(exe)) {
            PEAnalysis pe = AnalyzePEFile(exe);
            bool isUnsigned = (pe.trust == TrustStatus::UNSIGNED || pe.trust == TrustStatus::INVALID_SIGNATURE);
            if (!isUnsigned) continue;

            auto yHits = yara_.ScanFile(exe);
            auto stHit = StructuralRatDetector::AnalyzeFile(exe);
            bool isXWormMinuteTemp = (inTempDir && (interval == L"PT1M" || interval == L"PT2M"));

            if (!yHits.empty() || stHit.matched || (isUnsigned && (inWebRatExplorer || isXWormMinuteTemp || pe.has_koivm_section || pe.has_critical_proc_import))) {
                Finding f;
                f.category = Category::SCHEDULED_TASK;
                f.severity = Severity::CRITICAL;
                f.family = !yHits.empty() ? yHits[0].threat_name
                                          : (stHit.matched ? stHit.family : (inWebRatExplorer ? "Windows.RAT.WebRAT_v2" : "RAT.ScheduledTaskImplant"));
                f.target = "Task: " + WideToUtf8(relPath) + " -> " + WideToUtf8(exe);
                f.reason = !yHits.empty()
                    ? ("Задача планировщика запускает RAT (" + yHits[0].rule_name + ")")
                    : (stHit.matched ? stHit.detail : ("Задача планировщика перезапускает вредоносный файл: " + fullUtf8));
                f.task_name = relPath;
                f.file_path = exe;
                out.push_back(std::move(f));
                continue;
            }
        }

        static const std::regex taskLolbin(
            R"((powershell(\.exe)?\s+.*(-enc|-w\s+hidden|-windowstyle\s+hidden).*(downloadstring|frombase64string|iex\s*\()|(mshta|regsvr32)(\.exe)?\s+.*(http://|https://)))",
            std::regex::icase
        );
        if (std::regex_search(fullUtf8, taskLolbin)) {
            Finding f;
            f.category = Category::SCHEDULED_TASK;
            f.severity = Severity::HIGH;
            f.family = "RAT.TaskLOLBinStager";
            f.target = "Task: " + WideToUtf8(relPath);
            f.reason = "Скрытый сетевой загрузчик в задаче планировщика: " + fullUtf8.substr(0, 160);
            f.task_name = relPath;
            out.push_back(std::move(f));
        }
    }
}

void PersistenceScanner::ScanStartupFolders(std::vector<Finding>& out) const {
    std::vector<std::filesystem::path> dirs;
    std::set<std::wstring> seenDirs;
    auto pushDir = [&](const std::filesystem::path& p) {
        std::wstring low = ToLowerW(p.wstring());
        if (seenDirs.insert(low).second) dirs.push_back(p);
    };
    for (const auto& prof : EnumerateUserProfileDirs()) {
        pushDir(prof / L"AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup");
    }
    pushDir(ExpandEnvW(L"%PROGRAMDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"));

    static const std::regex lnkMaliciousRx(
        R"((\\appdata\\local\\temp\\|\\appdata\\local\\microsoft\\windows\\explorer\\|powershell.*(-enc|downloadstring|iex)|mshta.*http))",
        std::regex::icase
    );

    for (const auto& dir : dirs) {
        if (!std::filesystem::exists(dir)) continue;
        std::error_code ec;
        for (const auto& entry : std::filesystem::directory_iterator(dir, ec)) {
            if (!entry.is_regular_file()) continue;
            std::wstring nameLow = ToLowerW(entry.path().filename().wstring());
            if (nameLow == L"desktop.ini") continue;

            std::wstring ext = ToLowerW(entry.path().extension().wstring());

            if (ext == L".lnk") {
                std::string lnkUtf8 = WideToUtf8(ParseLnkTargetStatic(entry.path()));
                if (std::regex_search(lnkUtf8, lnkMaliciousRx)) {
                    Finding f;
                    f.category = Category::STARTUP_FILE;
                    f.severity = Severity::HIGH;
                    f.family = "RAT.StartupLnkPersistence";
                    f.target = WideToUtf8(entry.path().wstring());
                    f.reason = "Ярлык автозагрузки ведёт на временный файл или сетевой загрузчик: " + lnkUtf8.substr(0, 140);
                    f.file_path = entry.path().wstring();
                    out.push_back(std::move(f));
                }
                continue;
            }

            if (auto stHit = StructuralRatDetector::AnalyzeFile(entry.path()); stHit.matched) {
                Finding f;
                f.category = Category::STARTUP_FILE;
                f.severity = Severity::CRITICAL;
                f.family = stHit.family;
                f.target = WideToUtf8(entry.path().wstring());
                f.reason = stHit.detail;
                f.file_path = entry.path().wstring();
                out.push_back(std::move(f));
                continue;
            }

            auto yaraHits = yara_.ScanFile(entry.path());
            if (!yaraHits.empty()) {
                Finding f;
                f.category = Category::STARTUP_FILE;
                f.severity = Severity::CRITICAL;
                f.family = yaraHits[0].threat_name;
                f.target = WideToUtf8(entry.path().wstring());
                f.reason = "Клиент RAT в папке автозагрузки (" + yaraHits[0].rule_name + ")";
                f.file_path = entry.path().wstring();
                out.push_back(std::move(f));
                continue;
            }

            if (ext == L".exe" || ext == L".dll" || ext == L".scr") {
                PEAnalysis pe = AnalyzePEFile(entry.path());
                bool isUnsigned = (pe.trust == TrustStatus::UNSIGNED || pe.trust == TrustStatus::INVALID_SIGNATURE);
                if (isUnsigned && (pe.has_koivm_section || pe.has_critical_proc_import)) {
                    Finding f;
                    f.category = Category::STARTUP_FILE;
                    f.severity = Severity::CRITICAL;
                    f.family = "RAT.Startup.ProtectedImplant";
                    f.target = WideToUtf8(entry.path().wstring());
                    f.reason = "Защищённый криптопротектором модуль RAT в папке автозагрузки";
                    f.file_path = entry.path().wstring();
                    out.push_back(std::move(f));
                }
            }
        }
    }
}

void PersistenceScanner::ScanRemovableUsbWorms(std::vector<Finding>& out) const {
    wchar_t drives[512]{};
    DWORD len = GetLogicalDriveStringsW(511, drives);
    for (DWORD i = 0; i < len;) {
        std::wstring root(&drives[i]);
        i += (DWORD)root.size() + 1;
        if (GetDriveTypeW(root.c_str()) != DRIVE_REMOVABLE) continue;

        std::error_code ec;
        std::filesystem::path usbExe = std::filesystem::path(root) / L"USB.exe";
        bool hasUsbExe = std::filesystem::exists(usbExe, ec);

        for (const auto& entry : std::filesystem::directory_iterator(root, ec)) {
            if (entry.is_regular_file(ec) && ToLowerW(entry.path().extension().wstring()) == L".lnk") {
                std::wstring lnkText = ToLowerW(ParseLnkTargetStatic(entry.path()));
                if (lnkText.find(L"cmd.exe") != std::wstring::npos &&
                    (lnkText.find(L"usb.exe") != std::wstring::npos || lnkText.find(L"start explorer") != std::wstring::npos)) {
                    Finding f;
                    f.category = Category::USB_WORM_LNK;
                    f.severity = Severity::CRITICAL;
                    f.family = "RAT.XWorm.USB_LNK_Spreader";
                    f.target = WideToUtf8(entry.path().wstring());
                    f.reason = "Модуль USB-червя RAT (подмена папок ярлыками): " + WideToUtf8(root);
                    f.file_path = entry.path().wstring();
                    if (hasUsbExe) f.secondary_file_path = usbExe.wstring();
                    f.unhide_dir_path = root;
                    out.push_back(std::move(f));
                }
            }
        }
    }
}

namespace {

void InspectNtfsAdsHelper(const YaraEngine& yara, const std::filesystem::path& filePath, std::vector<Finding>& out) {
    DWORD fAttr = GetFileAttributesW(filePath.c_str());
    if (fAttr == INVALID_FILE_ATTRIBUTES || (fAttr & FILE_ATTRIBUTE_REPARSE_POINT)) return;
    WIN32_FIND_STREAM_DATA sdata{};
    HANDLE hSt = FindFirstStreamW(filePath.c_str(), FindStreamInfoStandard, &sdata, 0);
    if (hSt == INVALID_HANDLE_VALUE) return;
    do {
        std::wstring sname(sdata.cStreamName);
        std::wstring sLow = ToLowerW(sname);
        if (sLow == L"::$data" || sLow == L":zone.identifier:$data" ||
            sLow == L":smartscreen:$data" || sLow == L":encryptable:$data" ||
            sLow.find(L":com.dropbox") == 0) {
            continue;
        }
        if (sdata.StreamSize.QuadPart < 64 || sdata.StreamSize.QuadPart > 16LL * 1024 * 1024) {
            continue;
        }
        std::wstring fullStream = filePath.wstring() + sname;
        std::ifstream sin(fullStream.c_str(), std::ios::binary);
        if (!sin) continue;
        size_t readSz = static_cast<size_t>(std::min<LONGLONG>(sdata.StreamSize.QuadPart, 4LL * 1024 * 1024));
        std::vector<uint8_t> buf(readSz);
        sin.read(reinterpret_cast<char*>(buf.data()), readSz);
        size_t got = static_cast<size_t>(sin.gcount());
        if (got < 64) continue;
        bool isMz = (buf[0] == 'M' && buf[1] == 'Z');
        auto hits = yara.ScanBuffer(buf.data(), got, false);
        if (isMz || !hits.empty()) {
            Finding f;
            f.category = Category::YARA_MATCH;
            f.severity = Severity::CRITICAL;
            f.family = hits.empty() ? "RAT.Persistence.NtfsAdsPayload" : hits[0].threat_name;
            f.target = WideToUtf8(fullStream);
            f.reason = isMz
                ? "В альтернативном потоке NTFS (ADS) скрыт исполняемый модуль PE"
                : "В альтернативном потоке NTFS (ADS) обнаружен код RAT (" + hits[0].rule_name + ")";
            f.file_path = filePath.wstring();
            out.push_back(std::move(f));
        }
    } while (FindNextStreamW(hSt, &sdata));
    FindClose(hSt);
}

void InspectScriptOrLnkHelper(const YaraEngine& yara, const std::filesystem::path& filePath,
                              const std::wstring& ext, std::vector<Finding>& out) {
    std::error_code ec;
    auto fsz = std::filesystem::file_size(filePath, ec);
    if (ec || fsz < 16 || fsz > 2ULL * 1024 * 1024) return;
    if (ext == L".lnk") {
        std::wstring lnkCmd = ToLowerW(ParseLnkTargetStatic(filePath));
        if (!lnkCmd.empty() &&
            ((lnkCmd.find(L"powershell") != std::wstring::npos &&
              (lnkCmd.find(L"-enc") != std::wstring::npos ||
               lnkCmd.find(L"frombase64string") != std::wstring::npos ||
               lnkCmd.find(L"downloadstring") != std::wstring::npos ||
               lnkCmd.find(L"iex") != std::wstring::npos)) ||
             ((lnkCmd.find(L"mshta") != std::wstring::npos || lnkCmd.find(L"regsvr32") != std::wstring::npos) &&
              (lnkCmd.find(L"http://") != std::wstring::npos || lnkCmd.find(L"https://") != std::wstring::npos)))) {
            Finding f;
            f.category = Category::STARTUP_FILE;
            f.severity = Severity::CRITICAL;
            f.family = "RAT.Stager.MaliciousLnk";
            f.target = WideToUtf8(filePath.wstring());
            f.reason = "Ярлык .LNK в пользовательской папке запускает скрытый загрузчик RAT: " + WideToUtf8(lnkCmd.substr(0, 180));
            f.file_path = filePath.wstring();
            out.push_back(std::move(f));
            return;
        }
    }
    auto buf = ReadFileBytesCached(filePath, 2ULL * 1024 * 1024);
    if (!buf || buf->empty()) return;
    auto hits = yara.ScanBuffer(buf->data(), buf->size(), false);
    if (!hits.empty()) {
        Finding f;
        f.category = Category::YARA_MATCH;
        f.severity = hits[0].severity;
        f.family = hits[0].threat_name;
        f.target = WideToUtf8(filePath.wstring());
        f.reason = "В скрипте/ярлыке обнаружен загрузчик RAT (" + hits[0].rule_name + ")";
        f.file_path = filePath.wstring();
        out.push_back(std::move(f));
    }
}

void InspectDropFileCandidateHelper(const YaraEngine& yara, const std::filesystem::path& filePath,
                                    bool exeOnly, bool checkAdsAlways, std::vector<Finding>& out) {
    static const std::set<std::wstring> scanExts = {
        L".exe", L".dll", L".scr", L".com", L".bin", L".dat"
    };
    static const std::set<std::wstring> scriptDropExts = {
        L".lnk", L".hta", L".vbs", L".vbe", L".js", L".jse", L".bat", L".cmd", L".ps1"
    };
    std::error_code ec;
    if (!std::filesystem::is_regular_file(filePath, ec)) return;
    std::wstring ext = ToLowerW(filePath.extension().wstring());
    if (!exeOnly && scriptDropExts.count(ext) > 0) {
        std::wstring pLow = ToLowerW(filePath.parent_path().wstring());
        if (checkAdsAlways || pLow.find(L"\\downloads") != std::wstring::npos || pLow.find(L"\\desktop") != std::wstring::npos) {
            InspectScriptOrLnkHelper(yara, filePath, ext, out);
            InspectNtfsAdsHelper(yara, filePath, out);
        }
        return;
    }
    if (exeOnly) {
        if (ext != L".exe" && ext != L".scr") return;
    } else if (scanExts.count(ext) == 0) {
        return;
    }
    if (!exeOnly) {
        std::wstring pLow = ToLowerW(filePath.parent_path().wstring());
        if (checkAdsAlways || pLow.find(L"\\downloads") != std::wstring::npos || pLow.find(L"\\desktop") != std::wstring::npos) {
            InspectNtfsAdsHelper(yara, filePath, out);
        }
    }

    auto fsz = std::filesystem::file_size(filePath, ec);
    if (ec || fsz < 64 || fsz > 24ULL * 1024 * 1024) return;
    if (IsOwnExecutableFile(filePath)) return;

    TrustStatus tr = VerifyFileTrust(filePath.wstring());
    if (tr == TrustStatus::TRUSTED_MICROSOFT || tr == TrustStatus::TRUSTED_THIRD_PARTY) return;

    auto stHit = StructuralRatDetector::AnalyzeFile(filePath);
    if (stHit.matched) {
        Finding f;
        f.category = (stHit.family == "Windows.Trojan.Winlocker") ? Category::WINLOCKER_THREAT : Category::STRUCTURAL_INVARIANT;
        f.severity = Severity::CRITICAL;
        f.family = stHit.family;
        f.target = WideToUtf8(filePath.wstring());
        f.reason = stHit.detail;
        f.file_path = filePath.wstring();
        out.push_back(std::move(f));
        return;
    }

    auto hits = yara.ScanFile(filePath, 24);
    if (!hits.empty()) {
        Finding f;
        f.category = Category::YARA_MATCH;
        f.severity = hits[0].severity;
        f.family = hits[0].threat_name;
        f.target = WideToUtf8(filePath.wstring());
        f.reason = "Обнаружен модуль RAT на диске (" + hits[0].rule_name + ")";
        f.file_path = filePath.wstring();
        out.push_back(std::move(f));
    }
}

}

void PersistenceScanner::ScanDropDirectoriesYara(std::vector<Finding>& out) const {
    static const std::set<std::wstring> safeSubdirSkip = {
        L"microsoft", L"google", L"packages", L"package cache", L"programs",
        L"nvidia", L"amd", L"intel", L"jetbrains", L"pip", L"npm",
        L"antirat", L"squirreltemp", L"temp", L"cache", L"crashdumps"
    };

    std::vector<std::filesystem::path> flatDirs;
    std::set<std::wstring> seenFlat;
    auto pushFlat = [&](const std::filesystem::path& p) {
        std::wstring low = ToLowerW(p.wstring());
        if (!low.empty() && seenFlat.insert(low).second) flatDirs.push_back(p);
    };

    pushFlat(ExpandEnvW(L"%TEMP%"));
    pushFlat(ExpandEnvW(L"%PUBLIC%"));
    pushFlat(L"C:\\ProgramData\\Microsoft\\RuntimeBroker");
    pushFlat(L"C:\\ProgramData");

    for (const auto& prof : EnumerateUserProfileDirs()) {
        pushFlat(prof / L"Downloads");
        pushFlat(prof / L"Desktop");
        pushFlat(prof / L"AppData\\Local\\Temp");
        pushFlat(prof / L"AppData\\Roaming");
        pushFlat(prof / L"AppData\\Local\\Discord");
        pushFlat(prof / L"AppData\\Roaming\\Discord");
        pushFlat(prof / L"AppData\\Local\\Microsoft\\Edge");
        pushFlat(prof / L"AppData\\Local\\svchost");
        pushFlat(prof / L"AppData\\Local\\Adobe\\Acrobat");
    }

    for (const auto& base : flatDirs) {
        if (!std::filesystem::exists(base)) continue;
        std::error_code ec;
        for (const auto& entry : std::filesystem::directory_iterator(base, ec)) {
            if (entry.is_regular_file(ec)) {
                InspectDropFileCandidateHelper(yara_, entry.path(), false, false, out);
            } else if (entry.is_directory(ec)) {
                std::wstring dLow = ToLowerW(entry.path().filename().wstring());
                if (safeSubdirSkip.count(dLow) > 0) continue;
                int subCount = 0;
                for (const auto& subEntry : std::filesystem::directory_iterator(entry.path(), ec)) {
                    if (++subCount > 40) break;
                    if (subEntry.is_regular_file(ec)) {
                        InspectDropFileCandidateHelper(yara_, subEntry.path(), true, false, out);
                    }
                }
            }
        }
    }

    for (const auto& prof : EnumerateUserProfileDirs()) {
        std::filesystem::path localApp = prof / L"AppData\\Local";
        if (!std::filesystem::exists(localApp)) continue;
        std::error_code ec;
        for (const auto& entry : std::filesystem::directory_iterator(localApp, ec)) {
            if (!entry.is_directory(ec)) continue;
            std::wstring dLow = ToLowerW(entry.path().filename().wstring());
            if (safeSubdirSkip.count(dLow) > 0) continue;
            int subCount = 0;
            for (const auto& subEntry : std::filesystem::directory_iterator(entry.path(), ec)) {
                if (++subCount > 40) break;
                if (!subEntry.is_regular_file(ec)) continue;
                DWORD attrs = GetFileAttributesW(subEntry.path().c_str());
                bool isHiddenOrDiscord = (attrs != INVALID_FILE_ATTRIBUTES &&
                                          ((attrs & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM)) != 0 || dLow == L"discord"));
                InspectDropFileCandidateHelper(yara_, subEntry.path(), !isHiddenOrDiscord, false, out);
            }
        }
    }
}

size_t PersistenceScanner::ScanCustomDirectory(const std::filesystem::path& root, std::vector<Finding>& out) const {
    std::error_code ec;
    if (std::filesystem::is_regular_file(root, ec)) {
        InspectDropFileCandidateHelper(yara_, root, false, true, out);
        return 1;
    }
    if (!std::filesystem::is_directory(root, ec)) return 0;

    static const std::set<std::wstring> skipNames = {
        L"windows", L"$recycle.bin", L"system volume information", L"winsxs"
    };
    size_t checked = 0;
    constexpr size_t kMaxCustomFiles = 4000;
    std::vector<std::pair<std::filesystem::path, int>> stack = {{root, 0}};
    while (!stack.empty() && checked < kMaxCustomFiles) {
        auto [cur, depth] = std::move(stack.back());
        stack.pop_back();
        for (const auto& entry : std::filesystem::directory_iterator(cur, ec)) {
            if (checked >= kMaxCustomFiles) break;
            DWORD attrs = GetFileAttributesW(entry.path().c_str());
            if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT)) continue;
            if (entry.is_directory(ec)) {
                if (depth < 6) {
                    std::wstring dLow = ToLowerW(entry.path().filename().wstring());
                    if (skipNames.count(dLow) == 0) {
                        stack.emplace_back(entry.path(), depth + 1);
                    }
                }
            } else if (entry.is_regular_file(ec)) {
                InspectDropFileCandidateHelper(yara_, entry.path(), false, true, out);
                ++checked;
                if ((checked % 80) == 0) {
                    std::cout << "[PROGRESS] Проверено объектов: " << checked << "...\n";
                }
            }
        }
    }
    return checked;
}

void PersistenceScanner::ScanNetshPrintLsaMonitors(std::vector<Finding>& out) const {
    auto resolveSystemDll = [](const std::wstring& val) -> std::wstring {
        std::wstring exp = ExpandEnvW(val);
        if (exp.empty()) return {};
        if (exp.find(L'\\') == std::wstring::npos) {
            wchar_t sys[MAX_PATH]{};
            if (GetSystemDirectoryW(sys, MAX_PATH) > 0) {
                std::wstring cand = (std::filesystem::path(sys) / exp).wstring();
                if (!std::filesystem::exists(cand) && ToLowerW(cand).find(L".dll") == std::wstring::npos) {
                    cand += L".dll";
                }
                return cand;
            }
        }
        return exp;
    };

    HKEY hNetsh = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\NetSh", 0,
                      KEY_READ | KEY_WOW64_64KEY, &hNetsh) == ERROR_SUCCESS) {
        wchar_t valName[256]{};
        wchar_t valData[1024]{};
        for (DWORD idx = 0;; ++idx) {
            DWORD nlen = 256, dlen = sizeof(valData) - sizeof(wchar_t), tp = 0;
            if (RegEnumValueW(hNetsh, idx, valName, &nlen, nullptr, &tp, reinterpret_cast<LPBYTE>(valData), &dlen) != ERROR_SUCCESS) {
                break;
            }
            if (tp != REG_SZ && tp != REG_EXPAND_SZ) continue;
            std::wstring dllPath = resolveSystemDll(valData);
            if (!dllPath.empty() && std::filesystem::exists(dllPath) && !IsVerifiedSystemBinary(dllPath)) {
                Finding f;
                f.category = Category::REGISTRY_PERSIST;
                f.severity = Severity::HIGH;
                f.family = "RAT.Persistence.NetshHelperDll";
                f.target = "HKLM\\SOFTWARE\\Microsoft\\NetSh\\" + WideToUtf8(valName);
                f.reason = "Неподписанная Netsh Helper DLL: " + WideToUtf8(dllPath);
                f.reg_hive = L"HKLM";
                f.reg_subkey = L"SOFTWARE\\Microsoft\\NetSh";
                f.reg_value = valName;
                f.file_path = dllPath;
                out.push_back(std::move(f));
            }
        }
        RegCloseKey(hNetsh);
    }

    HKEY hMon = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Print\\Monitors", 0,
                      KEY_READ | KEY_WOW64_64KEY, &hMon) == ERROR_SUCCESS) {
        wchar_t subName[256]{};
        for (DWORD idx = 0;; ++idx) {
            DWORD nlen = 256;
            if (RegEnumKeyExW(hMon, idx, subName, &nlen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
            HKEY hItem = nullptr;
            if (RegOpenKeyExW(hMon, subName, 0, KEY_READ | KEY_WOW64_64KEY, &hItem) == ERROR_SUCCESS) {
                wchar_t drvBuf[1024]{};
                DWORD dsz = sizeof(drvBuf) - sizeof(wchar_t), tp = 0;
                if (RegQueryValueExW(hItem, L"Driver", nullptr, &tp, reinterpret_cast<LPBYTE>(drvBuf), &dsz) == ERROR_SUCCESS &&
                    (tp == REG_SZ || tp == REG_EXPAND_SZ)) {
                    std::wstring dllPath = resolveSystemDll(drvBuf);
                    if (!dllPath.empty() && std::filesystem::exists(dllPath) && !IsVerifiedSystemBinary(dllPath)) {
                        Finding f;
                        f.category = Category::REGISTRY_PERSIST;
                        f.severity = Severity::CRITICAL;
                        f.family = "RAT.Persistence.PrintMonitorDll";
                        f.target = "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Print\\Monitors\\" + WideToUtf8(subName);
                        f.reason = "Сторонняя неподписанная DLL в Print\\Monitors (выполняется от SYSTEM): " + WideToUtf8(dllPath);
                        f.reg_hive = L"HKLM";
                        f.reg_subkey = std::wstring(L"SYSTEM\\CurrentControlSet\\Control\\Print\\Monitors\\") + subName;
                        f.reg_delete_entire_key = true;
                        f.file_path = dllPath;
                        out.push_back(std::move(f));
                    }
                }
                RegCloseKey(hItem);
            }
        }
        RegCloseKey(hMon);
    }

    HKEY hLsa = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Lsa", 0,
                      KEY_READ | KEY_WOW64_64KEY, &hLsa) == ERROR_SUCCESS) {
        for (const wchar_t* lsaVal : {L"Notification Packages", L"Security Packages"}) {
            wchar_t mbuf[4096]{};
            DWORD msz = sizeof(mbuf) - sizeof(wchar_t), tp = 0;
            if (RegQueryValueExW(hLsa, lsaVal, nullptr, &tp, reinterpret_cast<LPBYTE>(mbuf), &msz) == ERROR_SUCCESS &&
                tp == REG_MULTI_SZ) {
                const wchar_t* p = mbuf;
                while (*p) {
                    std::wstring item(p);
                    p += item.size() + 1;
                    std::wstring low = ToLowerW(item);
                    if (low == L"\"\"" || low.empty()) continue;
                    std::wstring dllPath = resolveSystemDll(item);
                    if (!dllPath.empty() && std::filesystem::exists(dllPath) && !IsVerifiedSystemBinary(dllPath)) {
                        Finding f;
                        f.category = Category::REGISTRY_PERSIST;
                        f.severity = Severity::CRITICAL;
                        f.family = "RAT.Persistence.LsaPackage";
                        f.target = "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\" + WideToUtf8(lsaVal) + " (" + WideToUtf8(item) + ")";
                        f.reason = "Неподписанный модуль в LSA Security/Notification Packages: " + WideToUtf8(dllPath);
                        f.file_path = dllPath;
                        out.push_back(std::move(f));
                    }
                }
            }
        }
        RegCloseKey(hLsa);
    }
}

void PersistenceScanner::ScanActiveSetupDiscordAndShortcuts(std::vector<Finding>& out) const {
    struct HiveItem {
        HKEY hive;
        const wchar_t* name;
    };
    for (const auto& h : std::vector<HiveItem>{{HKEY_LOCAL_MACHINE, L"HKLM"}, {HKEY_CURRENT_USER, L"HKCU"}}) {
        const std::wstring base = L"SOFTWARE\\Microsoft\\Active Setup\\Installed Components";
        for (REGSAM wow : {static_cast<REGSAM>(KEY_WOW64_64KEY), static_cast<REGSAM>(KEY_WOW64_32KEY)}) {
            HKEY hRoot = nullptr;
            if (RegOpenKeyExW(h.hive, base.c_str(), 0, KEY_READ | wow, &hRoot) != ERROR_SUCCESS) continue;
            wchar_t comp[256]{};
            for (DWORD idx = 0;; ++idx) {
                DWORD nlen = 256;
                if (RegEnumKeyExW(hRoot, idx, comp, &nlen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
                HKEY hComp = nullptr;
                if (RegOpenKeyExW(hRoot, comp, 0, KEY_READ | wow, &hComp) != ERROR_SUCCESS) continue;
                wchar_t stub[2048]{};
                DWORD ssz = sizeof(stub) - sizeof(wchar_t), tp = 0;
                if (RegQueryValueExW(hComp, L"StubPath", nullptr, &tp, reinterpret_cast<LPBYTE>(stub), &ssz) == ERROR_SUCCESS &&
                    (tp == REG_SZ || tp == REG_EXPAND_SZ) && stub[0] != L'\0') {
                    std::wstring expanded = ExpandEnvW(stub);
                    std::wstring cmdLow = ToLowerW(expanded);
                    std::wstring exe = ExtractExecutableFromCommandW(expanded);
                    bool suspScript = (cmdLow.find(L"powershell") != std::wstring::npos ||
                                       cmdLow.find(L"mshta") != std::wstring::npos ||
                                       cmdLow.find(L"wscript") != std::wstring::npos ||
                                       cmdLow.find(L"cscript") != std::wstring::npos ||
                                       cmdLow.find(L"cmd.exe /c") != std::wstring::npos ||
                                       cmdLow.find(L"javascript:") != std::wstring::npos ||
                                       cmdLow.find(L"vbscript:") != std::wstring::npos ||
                                       cmdLow.find(L"http://") != std::wstring::npos ||
                                       cmdLow.find(L"https://") != std::wstring::npos);
                    if (!suspScript && (cmdLow.find(L"rundll32") != std::wstring::npos ||
                                        cmdLow.find(L"regsvr32") != std::wstring::npos)) {
                        if (cmdLow.find(L"\\users\\") != std::wstring::npos ||
                            cmdLow.find(L"\\appdata\\") != std::wstring::npos ||
                            cmdLow.find(L"\\temp\\") != std::wstring::npos ||
                            cmdLow.find(L"\\programdata\\") != std::wstring::npos) {
                            suspScript = true;
                        } else {
                            auto trimW = [](std::wstring s) {
                                size_t a = s.find_first_not_of(L" \t\r\n");
                                if (a == std::wstring::npos) return std::wstring{};
                                size_t b = s.find_last_not_of(L" \t\r\n");
                                return s.substr(a, b - a + 1);
                            };
                            size_t sp = expanded.find_first_of(L" \t");
                            if (sp != std::wstring::npos) {
                                std::wstring argPart = trimW(expanded.substr(sp + 1));
                                while (argPart.rfind(L"/", 0) == 0 || argPart.rfind(L"-", 0) == 0) {
                                    size_t sp2 = argPart.find_first_of(L" \t");
                                    if (sp2 == std::wstring::npos) { argPart.clear(); break; }
                                    argPart = trimW(argPart.substr(sp2 + 1));
                                }
                                size_t comma = argPart.find(L',');
                                if (comma != std::wstring::npos) argPart = argPart.substr(0, comma);
                                if (!argPart.empty() && argPart.front() == L'"') {
                                    size_t q2 = argPart.find(L'"', 1);
                                    if (q2 != std::wstring::npos) argPart = argPart.substr(1, q2 - 1);
                                }
                                std::wstring dllTarget = trimW(argPart);
                                if (!dllTarget.empty() && std::filesystem::exists(dllTarget) &&
                                    !IsVerifiedSystemBinary(dllTarget)) {
                                    suspScript = true;
                                }
                            }
                        }
                    }
                    bool suspPath = !exe.empty() && IsUserWritableSuspiciousPath(exe);
                    if (suspScript || suspPath) {
                        Finding f;
                        f.category = Category::REGISTRY_PERSIST;
                        f.severity = Severity::HIGH;
                        f.family = "RAT.Persistence.ActiveSetup";
                        f.target = WideToUtf8(h.name) + "\\Active Setup\\" + WideToUtf8(comp);
                        f.reason = "Подозрительная команда автозапуска Active Setup: " + WideToUtf8(stub);
                        f.reg_hive = h.name;
                        f.reg_subkey = base + L"\\" + comp;
                        f.reg_value = L"StubPath";
                        f.reg_delete_entire_key = true;
                        if (!exe.empty() && std::filesystem::exists(exe)) f.file_path = exe;
                        out.push_back(std::move(f));
                    }
                }
                RegCloseKey(hComp);
            }
            RegCloseKey(hRoot);
        }
    }

    std::error_code ec;
    for (const auto& prof : EnumerateUserProfileDirs()) {
        std::filesystem::path localApp = prof / L"AppData\\Local";
        for (const wchar_t* dname : {L"Discord", L"DiscordCanary", L"DiscordPTB"}) {
            std::filesystem::path dRoot = localApp / dname;
            if (!std::filesystem::is_directory(dRoot, ec)) continue;
            for (const auto& appDir : std::filesystem::directory_iterator(dRoot, ec)) {
                if (!appDir.is_directory(ec)) continue;
                if (ToLowerW(appDir.path().filename().wstring()).rfind(L"app-", 0) != 0) continue;
                std::filesystem::path modsDir = appDir.path() / L"modules";
                if (!std::filesystem::is_directory(modsDir, ec)) continue;
                for (const auto& modDir : std::filesystem::directory_iterator(modsDir, ec)) {
                    if (!modDir.is_directory(ec)) continue;
                    if (ToLowerW(modDir.path().filename().wstring()).rfind(L"discord_desktop_core-", 0) != 0) continue;
                    std::filesystem::path idxJs = modDir.path() / L"discord_desktop_core" / L"index.js";
                    if (!std::filesystem::is_regular_file(idxJs, ec)) continue;
                    uint64_t fsz = std::filesystem::file_size(idxJs, ec);
                    std::ifstream fin(idxJs, std::ios::binary);
                    if (!fin) continue;
                    std::string jsText(static_cast<size_t>(std::min<uint64_t>(fsz, 65536)), '\0');
                    fin.read(jsText.data(), static_cast<std::streamsize>(jsText.size()));
                    std::string low = ToLowerA(jsText);

                    bool isKnownClientMod = (low.find("betterdiscord") != std::string::npos ||
                                             low.find("vencord") != std::string::npos ||
                                             low.find("shelter") != std::string::npos);
                    bool hasMaliciousJs = (low.find("http://") != std::string::npos ||
                                           low.find("https://") != std::string::npos ||
                                           low.find("api/webhooks") != std::string::npos ||
                                           low.find("child_process") != std::string::npos ||
                                           low.find("eval(") != std::string::npos ||
                                           low.find("fromcharcode") != std::string::npos ||
                                           low.find("localstorage") != std::string::npos ||
                                           low.find("dpapi") != std::string::npos ||
                                           low.find("unprotectdata") != std::string::npos);
                    if (!isKnownClientMod && (hasMaliciousJs || fsz > 180)) {
                        Finding f;
                        f.category = Category::STARTUP_FILE;
                        f.severity = Severity::CRITICAL;
                        f.family = "RAT.DiscordClientInjection";
                        f.target = WideToUtf8(idxJs.wstring());
                        f.reason = "Обнаружена инъекция вредоносного JS-кода в клиент Discord (discord_desktop_core\\index.js)";
                        f.file_path = idxJs.wstring();
                        out.push_back(std::move(f));
                    }
                }
            }
        }
    }

    std::vector<std::filesystem::path> shortcutDirs;
    for (const auto& prof : EnumerateUserProfileDirs()) {
        shortcutDirs.push_back(prof / L"Desktop");
        shortcutDirs.push_back(prof / L"AppData\\Roaming\\Microsoft\\Internet Explorer\\Quick Launch\\User Pinned\\TaskBar");
        shortcutDirs.push_back(prof / L"AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs");
    }
    shortcutDirs.push_back(ExpandEnvW(L"%PUBLIC%\\Desktop"));
    static const std::regex lnkBrowserHijackRx(
        R"((chrome|msedge|brave|opera|browser|firefox)\.exe.*(--load-extension|--disable-web-security))",
        std::regex::icase
    );
    static const std::regex lnkCmdStagerRx(
        R"((powershell.*(-enc|downloadstring|iex)|mshta.*https?://|cmd\.exe.*/c.*curl))",
        std::regex::icase
    );

    for (const auto& sdir : shortcutDirs) {
        if (!std::filesystem::is_directory(sdir, ec)) continue;
        for (const auto& entry : std::filesystem::directory_iterator(sdir, ec)) {
            if (!entry.is_regular_file(ec)) continue;
            if (ToLowerW(entry.path().extension().wstring()) != L".lnk") continue;
            std::string lnkUtf8 = WideToUtf8(ParseLnkTargetStatic(entry.path()));
            if (lnkUtf8.empty()) continue;
            if (std::regex_search(lnkUtf8, lnkBrowserHijackRx)) {
                Finding f;
                f.category = Category::STARTUP_FILE;
                f.severity = Severity::HIGH;
                f.family = "RAT.BrowserShortcutExtensionHijack";
                f.target = WideToUtf8(entry.path().wstring());
                f.reason = "Ярлык браузера модифицирован для скрытой подгрузки расширения (--load-extension): " + lnkUtf8.substr(0, 140);
                f.file_path = entry.path().wstring();
                out.push_back(std::move(f));
            } else if (std::regex_search(lnkUtf8, lnkCmdStagerRx)) {
                Finding f;
                f.category = Category::STARTUP_FILE;
                f.severity = Severity::CRITICAL;
                f.family = "RAT.ShortcutStager";
                f.target = WideToUtf8(entry.path().wstring());
                f.reason = "Ярлык содержит скрытую команду загрузки пейлоада: " + lnkUtf8.substr(0, 140);
                f.file_path = entry.path().wstring();
                out.push_back(std::move(f));
            }
        }
    }
}

void PersistenceScanner::ScanHostsFile(std::vector<Finding>& out) const {
    std::filesystem::path hosts = L"C:\\Windows\\System32\\drivers\\etc\\hosts";
    std::ifstream in(hosts);
    if (!in) return;

    static const std::vector<std::string> avDomains = {
        "virustotal.com", "kaspersky.", "drweb.", "malwarebytes.com", "eset.com",
        "bitdefender.com", "avast.com", "defender.microsoft.com", "windowsupdate.microsoft.com",
        "any.run", "hybrid-analysis.com"
    };

    std::vector<std::string> badLines;
    std::string line;
    while (std::getline(in, line)) {
        std::string s = line;
        while (!s.empty() && std::isspace((unsigned char)s.front())) s.erase(s.begin());
        if (s.empty() || s[0] == '#') continue;
        std::string low = ToLowerA(s);
        for (const auto& d : avDomains) {
            if (low.find(d) != std::string::npos) {
                badLines.push_back(s);
                break;
            }
        }
    }

    if (!badLines.empty()) {
        Finding f;
        f.category = Category::HOSTS_HIJACK;
        f.severity = Severity::HIGH;
        f.family = "RAT.HostsAVDomainBlocker";
        f.target = WideToUtf8(hosts.wstring());
        f.reason = "Блокировка сайтов антивирусов в файле hosts (" + std::to_string(badLines.size()) + " строк)";
        f.file_path = hosts.wstring();
        f.bad_hosts_lines = std::move(badLines);
        out.push_back(std::move(f));
    }
}

}
