#include "pe_trust.hpp"
#include <aclapi.h>
#include <sddl.h>
#include <softpub.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <mscat.h>
#include <cmath>
#include <cstring>
#include <fstream>
#include <mutex>
#include <unordered_map>

namespace antirat {

namespace {
std::mutex g_trust_mutex;
std::unordered_map<std::wstring, TrustStatus> g_trust_cache;
std::mutex g_pe_mutex;
std::unordered_map<std::wstring, PEAnalysis> g_pe_cache;

bool CheckSignerIsMicrosoft(HANDLE hStateData) {
    CRYPT_PROVIDER_DATA* provData = WTHelperProvDataFromStateData(hStateData);
    if (!provData) return false;
    CRYPT_PROVIDER_SGNR* sgnr = WTHelperGetProvSignerFromChain(provData, 0, FALSE, 0);
    if (!sgnr || !sgnr->pasCertChain || sgnr->csCertChain == 0) return false;
    PCCERT_CONTEXT cert = sgnr->pasCertChain[0].pCert;
    if (!cert) return false;

    wchar_t nameBuf[256]{};
    CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, nameBuf, 256);
    std::wstring low = ToLowerW(nameBuf);
    return low.find(L"microsoft") != std::wstring::npos;
}

TrustStatus VerifyEmbeddedTrust(const std::wstring& file_path) {
    WINTRUST_FILE_INFO fileInfo{};
    fileInfo.cbStruct = sizeof(fileInfo);
    fileInfo.pcwszFilePath = file_path.c_str();

    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA wtd{};
    wtd.cbStruct = sizeof(wtd);
    wtd.dwUIChoice = WTD_UI_NONE;
    wtd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wtd.dwUnionChoice = WTD_CHOICE_FILE;
    wtd.pFile = &fileInfo;
    wtd.dwStateAction = WTD_STATEACTION_VERIFY;
    wtd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;

    LONG status = WinVerifyTrust(nullptr, &action, &wtd);
    bool isMs = false;
    if (status == ERROR_SUCCESS) {
        isMs = CheckSignerIsMicrosoft(wtd.hWVTStateData);
    }

    wtd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &action, &wtd);

    if (status == ERROR_SUCCESS) {
        return isMs ? TrustStatus::TRUSTED_MICROSOFT : TrustStatus::TRUSTED_THIRD_PARTY;
    }
    if (status == TRUST_E_NOSIGNATURE) {
        return TrustStatus::UNSIGNED;
    }
    return TrustStatus::INVALID_SIGNATURE;
}

TrustStatus VerifyCatalogTrustWithAlg(HANDLE hFile, const std::wstring& file_path, const wchar_t* hashAlg) {
    using FnAcquire2 = BOOL(WINAPI*)(HCATADMIN*, const GUID*, PCWSTR, PCCERT_STRONG_SIGN_PARA, DWORD);
    using FnCalcHash2 = BOOL(WINAPI*)(HCATADMIN, HANDLE, DWORD*, BYTE*, DWORD);

    HMODULE hWinTrust = GetModuleHandleW(L"wintrust.dll");
    if (!hWinTrust) hWinTrust = LoadLibraryW(L"wintrust.dll");
    auto pAcquire2 = hWinTrust ? reinterpret_cast<FnAcquire2>(reinterpret_cast<void*>(GetProcAddress(hWinTrust, "CryptCATAdminAcquireContext2"))) : nullptr;
    auto pCalc2 = hWinTrust ? reinterpret_cast<FnCalcHash2>(reinterpret_cast<void*>(GetProcAddress(hWinTrust, "CryptCATAdminCalcHashFromFileHandle2"))) : nullptr;

    HCATADMIN hCatAdmin = nullptr;
    bool useV2 = (hashAlg != nullptr && pAcquire2 != nullptr && pCalc2 != nullptr);
    if (useV2) {
        if (!pAcquire2(&hCatAdmin, nullptr, hashAlg, nullptr, 0)) return TrustStatus::UNSIGNED;
    } else {
        if (!CryptCATAdminAcquireContext(&hCatAdmin, nullptr, 0)) return TrustStatus::UNSIGNED;
    }

    SetFilePointer(hFile, 0, nullptr, FILE_BEGIN);
    DWORD hashLen = 0;
    if (useV2) {
        pCalc2(hCatAdmin, hFile, &hashLen, nullptr, 0);
    } else {
        CryptCATAdminCalcHashFromFileHandle(hFile, &hashLen, nullptr, 0);
    }
    if (hashLen == 0 || hashLen > 128) {
        CryptCATAdminReleaseContext(hCatAdmin, 0);
        return TrustStatus::UNSIGNED;
    }

    std::vector<BYTE> hash(hashLen);
    BOOL hashOk = useV2
        ? pCalc2(hCatAdmin, hFile, &hashLen, hash.data(), 0)
        : CryptCATAdminCalcHashFromFileHandle(hFile, &hashLen, hash.data(), 0);
    if (!hashOk) {
        CryptCATAdminReleaseContext(hCatAdmin, 0);
        return TrustStatus::UNSIGNED;
    }

    HCATINFO hCatInfo = CryptCATAdminEnumCatalogFromHash(hCatAdmin, hash.data(), hashLen, 0, nullptr);
    if (!hCatInfo) {
        CryptCATAdminReleaseContext(hCatAdmin, 0);
        return TrustStatus::UNSIGNED;
    }

    CATALOG_INFO catInfo{};
    catInfo.cbStruct = sizeof(catInfo);
    TrustStatus result = TrustStatus::UNSIGNED;

    if (CryptCATCatalogInfoFromContext(hCatInfo, &catInfo, 0)) {
        WINTRUST_CATALOG_INFO wci{};
        wci.cbStruct = sizeof(wci);
        wci.pcwszCatalogFilePath = catInfo.wszCatalogFile;
        wci.pcwszMemberFilePath = file_path.c_str();
        wci.hMemberFile = hFile;
        wci.pbCalculatedFileHash = hash.data();
        wci.cbCalculatedFileHash = hashLen;

        GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        WINTRUST_DATA wtd{};
        wtd.cbStruct = sizeof(wtd);
        wtd.dwUIChoice = WTD_UI_NONE;
        wtd.fdwRevocationChecks = WTD_REVOKE_NONE;
        wtd.dwUnionChoice = WTD_CHOICE_CATALOG;
        wtd.pCatalog = &wci;
        wtd.dwStateAction = WTD_STATEACTION_VERIFY;
        wtd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;

        LONG st = WinVerifyTrust(nullptr, &action, &wtd);
        if (st == ERROR_SUCCESS) {
            bool isMs = CheckSignerIsMicrosoft(wtd.hWVTStateData);
            result = isMs ? TrustStatus::TRUSTED_MICROSOFT : TrustStatus::TRUSTED_THIRD_PARTY;
        }
        wtd.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(nullptr, &action, &wtd);
    }

    CryptCATAdminReleaseCatalogContext(hCatAdmin, hCatInfo, 0);
    CryptCATAdminReleaseContext(hCatAdmin, 0);
    return result;
}

TrustStatus VerifyCatalogTrust(const std::wstring& file_path) {
    HANDLE hFile = CreateFileW(file_path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return TrustStatus::FILE_NOT_FOUND;

    TrustStatus res = VerifyCatalogTrustWithAlg(hFile, file_path, L"SHA256");
    if (res == TrustStatus::UNSIGNED) {
        res = VerifyCatalogTrustWithAlg(hFile, file_path, nullptr);
    }
    CloseHandle(hFile);
    return res;
}

double ComputeEntropy(const uint8_t* data, size_t len) {
    if (len == 0) return 0.0;
    size_t counts[256]{};
    for (size_t i = 0; i < len; ++i) counts[data[i]]++;
    double ent = 0.0;
    double dlen = static_cast<double>(len);
    for (int i = 0; i < 256; ++i) {
        if (counts[i] == 0) continue;
        double p = static_cast<double>(counts[i]) / dlen;
        ent -= p * std::log2(p);
    }
    return ent;
}

uint32_t RvaToOffset(uint32_t rva, const IMAGE_SECTION_HEADER* sections, uint16_t numSections, size_t fileSize) {
    for (uint16_t i = 0; i < numSections; ++i) {
        uint64_t va = sections[i].VirtualAddress;
        uint64_t rawSz = sections[i].SizeOfRawData;
        uint64_t virtSz = sections[i].Misc.VirtualSize;
        uint64_t span = (virtSz > rawSz) ? virtSz : rawSz;
        if (rva >= va && (uint64_t)rva < va + span) {
            uint64_t off = (uint64_t)sections[i].PointerToRawData + ((uint64_t)rva - va);
            if (off < fileSize) return static_cast<uint32_t>(off);
        }
    }
    return 0;
}
std::wstring BuildStampedCacheKey(const std::wstring& path) {
    std::error_code ec;
    std::filesystem::path p(path);
    auto sz = std::filesystem::file_size(p, ec);
    uint64_t fsz = ec ? 0 : static_cast<uint64_t>(sz);
    auto ft = std::filesystem::last_write_time(p, ec);
    int64_t mt = ec ? 0 : static_cast<int64_t>(ft.time_since_epoch().count());
    return ToLowerW(path) + L"|" + std::to_wstring(fsz) + L"|" + std::to_wstring(mt);
}
}

TrustStatus VerifyFileTrust(const std::wstring& file_path) {
    if (!std::filesystem::exists(file_path)) {
        return TrustStatus::FILE_NOT_FOUND;
    }

    std::wstring key = BuildStampedCacheKey(file_path);
    {
        std::lock_guard<std::mutex> lk(g_trust_mutex);
        auto it = g_trust_cache.find(key);
        if (it != g_trust_cache.end()) return it->second;
    }

    TrustStatus st = VerifyEmbeddedTrust(file_path);
    std::wstring lowPath = ToLowerW(file_path);
    if (st == TrustStatus::UNSIGNED && lowPath.rfind(L"c:\\windows\\", 0) == 0) {
        TrustStatus catSt = VerifyCatalogTrust(file_path);
        if (catSt == TrustStatus::TRUSTED_MICROSOFT || catSt == TrustStatus::TRUSTED_THIRD_PARTY) {
            st = catSt;
        }
    }

    {
        std::lock_guard<std::mutex> lk(g_trust_mutex);
        if (g_trust_cache.size() >= 4096) g_trust_cache.clear();
        g_trust_cache[key] = st;
    }
    return st;
}

bool IsVerifiedSystemBinary(const std::wstring& file_path) {
    if (file_path.empty() || !IsLegitWindowsSystemPath(file_path)) return false;
    TrustStatus tr = VerifyFileTrust(file_path);
    return tr == TrustStatus::TRUSTED_MICROSOFT || tr == TrustStatus::TRUSTED_THIRD_PARTY;
}

bool IsOwnedByTrustedInstaller(const std::wstring& file_path) {
    if (file_path.empty()) return false;
    PSID pOwner = nullptr;
    PSECURITY_DESCRIPTOR pSd = nullptr;
    DWORD rc = GetNamedSecurityInfoW(file_path.c_str(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
                                     &pOwner, nullptr, nullptr, nullptr, &pSd);
    if (rc != ERROR_SUCCESS || !pOwner) {
        if (pSd) LocalFree(pSd);
        return false;
    }
    LPWSTR sidStr = nullptr;
    bool isTi = false;
    if (ConvertSidToStringSidW(pOwner, &sidStr) && sidStr) {
        isTi = (wcsncmp(sidStr, L"S-1-5-80-956008885-", 19) == 0);
        LocalFree(sidStr);
    }
    if (pSd) LocalFree(pSd);
    return isTi;
}

PEAnalysis AnalyzePEFile(const std::filesystem::path& file_path) {
    if (!std::filesystem::exists(file_path)) return {};
    std::wstring cacheKey = BuildStampedCacheKey(file_path.wstring());
    {
        std::lock_guard<std::mutex> lk(g_pe_mutex);
        auto it = g_pe_cache.find(cacheKey);
        if (it != g_pe_cache.end()) return it->second;
    }

    PEAnalysis res{};
    res.trust = VerifyFileTrust(file_path.wstring());

    std::ifstream f(file_path, std::ios::binary | std::ios::ate);
    if (!f) return res;
    std::streamsize totalDiskSize = f.tellg();
    if (totalDiskSize < (std::streamsize)sizeof(IMAGE_DOS_HEADER)) return res;
    f.seekg(0, std::ios::beg);

    std::vector<uint8_t> hdr(std::min<size_t>((size_t)totalDiskSize, 4096));
    if (!f.read(reinterpret_cast<char*>(hdr.data()), hdr.size())) return res;

    IMAGE_DOS_HEADER dosH{};
    std::memcpy(&dosH, hdr.data(), sizeof(dosH));
    if (dosH.e_magic != IMAGE_DOS_SIGNATURE) return res;
    if (dosH.e_lfanew <= 0 || (size_t)dosH.e_lfanew > hdr.size() - sizeof(IMAGE_NT_HEADERS32)) return res;

    uint32_t ntSigH = 0;
    std::memcpy(&ntSigH, hdr.data() + dosH.e_lfanew, sizeof(ntSigH));
    if (ntSigH != IMAGE_NT_SIGNATURE) return res;

    IMAGE_FILE_HEADER fhH{};
    std::memcpy(&fhH, hdr.data() + dosH.e_lfanew + 4, sizeof(fhH));
    uint16_t magicH = 0;
    std::memcpy(&magicH, hdr.data() + dosH.e_lfanew + 4 + sizeof(IMAGE_FILE_HEADER), sizeof(magicH));
    if (magicH != IMAGE_NT_OPTIONAL_HDR64_MAGIC && magicH != IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        return res;
    }

    size_t secOffH = (size_t)dosH.e_lfanew + 4 + sizeof(IMAGE_FILE_HEADER) + fhH.SizeOfOptionalHeader;
    uint64_t endOfPe = 0;
    if (fhH.NumberOfSections <= 64 && secOffH + (size_t)fhH.NumberOfSections * sizeof(IMAGE_SECTION_HEADER) <= hdr.size()) {
        const auto* secH = reinterpret_cast<const IMAGE_SECTION_HEADER*>(hdr.data() + secOffH);
        for (uint16_t i = 0; i < fhH.NumberOfSections; ++i) {
            uint64_t secEndOff = (uint64_t)secH[i].PointerToRawData + (uint64_t)secH[i].SizeOfRawData;
            if (secEndOff > endOfPe) endOfPe = secEndOff;
        }
    }

    uint64_t uDiskSize = static_cast<uint64_t>(totalDiskSize);
    if (endOfPe > 0 && endOfPe < uDiskSize) {
        res.core_pe_size = endOfPe;
        res.overlay_size = uDiskSize - endOfPe;
        if (res.overlay_size >= 4 * 1024 * 1024) {
            res.has_bloated_overlay = true;
        }
    } else {
        res.core_pe_size = uDiskSize;
    }

    size_t readLen = static_cast<size_t>(std::min<uint64_t>(res.core_pe_size, 48ULL * 1024 * 1024));
    if (readLen < sizeof(IMAGE_DOS_HEADER)) return res;

    f.seekg(0, std::ios::beg);
    std::vector<uint8_t> buf(readLen);
    if (!f.read(reinterpret_cast<char*>(buf.data()), readLen)) return res;

    IMAGE_DOS_HEADER dos{};
    std::memcpy(&dos, buf.data(), sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE) return res;
    if (dos.e_lfanew <= 0 || (size_t)dos.e_lfanew > buf.size() - sizeof(IMAGE_NT_HEADERS32)) return res;

    uint32_t sig = 0;
    std::memcpy(&sig, buf.data() + dos.e_lfanew, sizeof(sig));
    if (sig != IMAGE_NT_SIGNATURE) return res;

    IMAGE_FILE_HEADER fh{};
    std::memcpy(&fh, buf.data() + dos.e_lfanew + 4, sizeof(fh));
    uint16_t magic = 0;
    std::memcpy(&magic, buf.data() + dos.e_lfanew + 4 + sizeof(IMAGE_FILE_HEADER), sizeof(magic));

    res.is_valid_pe = true;
    uint32_t importRva = 0;
    size_t secTableOff = (size_t)dos.e_lfanew + 4 + sizeof(IMAGE_FILE_HEADER) + fh.SizeOfOptionalHeader;

    if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        if ((size_t)dos.e_lfanew > buf.size() - sizeof(IMAGE_NT_HEADERS64)) return res;
        res.is_64bit = true;
        IMAGE_NT_HEADERS64 nt64{};
        std::memcpy(&nt64, buf.data() + dos.e_lfanew, sizeof(nt64));
        res.entry_point_rva = nt64.OptionalHeader.AddressOfEntryPoint;
        if (nt64.OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_IMPORT) {
            importRva = nt64.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
        }
        if (nt64.OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR) {
            res.is_dotnet = nt64.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].VirtualAddress != 0;
        }
    } else if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        res.is_64bit = false;
        IMAGE_NT_HEADERS32 nt32{};
        std::memcpy(&nt32, buf.data() + dos.e_lfanew, sizeof(nt32));
        res.entry_point_rva = nt32.OptionalHeader.AddressOfEntryPoint;
        if (nt32.OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_IMPORT) {
            importRva = nt32.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
        }
        if (nt32.OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR) {
            res.is_dotnet = nt32.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].VirtualAddress != 0;
        }
    } else {
        return res;
    }

    uint16_t numSec = fh.NumberOfSections;
    if (numSec > 64 || secTableOff + (size_t)numSec * sizeof(IMAGE_SECTION_HEADER) > buf.size()) return res;
    const auto* sections = reinterpret_cast<const IMAGE_SECTION_HEADER*>(buf.data() + secTableOff);

    for (uint16_t i = 0; i < numSec; ++i) {
        char sname[9]{};
        std::memcpy(sname, sections[i].Name, 8);
        std::string secStr(sname);
        if (secStr == ".o_o" || secStr == ".koi" || secStr.rfind(".RO", 0) == 0) {
            res.has_koivm_section = true;
            res.notable_imports.push_back("KoiVM/Beds-Protector (" + secStr + ")");
        }
        uint32_t ch = sections[i].Characteristics;
        if ((ch & IMAGE_SCN_MEM_EXECUTE) && (ch & IMAGE_SCN_MEM_WRITE)) {
            res.has_rwx_section = true;
        }
        uint64_t rawPtr = sections[i].PointerToRawData;
        uint64_t rawSz = sections[i].SizeOfRawData;
        if (rawSz >= 1024 && rawPtr + rawSz <= buf.size()) {
            double ent = ComputeEntropy(buf.data() + rawPtr, (size_t)rawSz);
            if (ent > res.max_section_entropy) {
                res.max_section_entropy = ent;
                res.high_entropy_section = sname;
            }
        }
    }

    if (importRva != 0) {
        uint32_t impOff = RvaToOffset(importRva, sections, numSec, buf.size());
        std::set<std::string> apis;
        int descSafety = 0;
        while (impOff != 0 && (uint64_t)impOff + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= buf.size() && descSafety++ < 256) {
            IMAGE_IMPORT_DESCRIPTOR desc{};
            std::memcpy(&desc, buf.data() + impOff, sizeof(desc));
            if (desc.Name == 0 && desc.FirstThunk == 0) break;

            uint32_t thunkRva = desc.OriginalFirstThunk ? desc.OriginalFirstThunk : desc.FirstThunk;
            uint32_t thunkOff = RvaToOffset(thunkRva, sections, numSec, buf.size());
            size_t step = res.is_64bit ? 8 : 4;

            int safety = 0;
            while (thunkOff != 0 && (uint64_t)thunkOff + step <= buf.size() && safety++ < 2000) {
                uint64_t val = 0;
                if (res.is_64bit) {
                    std::memcpy(&val, buf.data() + thunkOff, 8);
                } else {
                    uint32_t v32 = 0;
                    std::memcpy(&v32, buf.data() + thunkOff, 4);
                    val = v32;
                }
                if (val == 0) break;
                bool isOrdinal = res.is_64bit ? ((val & IMAGE_ORDINAL_FLAG64) != 0) : ((val & IMAGE_ORDINAL_FLAG32) != 0);
                if (!isOrdinal) {
                    uint32_t nameOff = RvaToOffset(static_cast<uint32_t>(val & 0x7FFFFFFFu), sections, numSec, buf.size());
                    if (nameOff != 0 && (uint64_t)nameOff + 3 < buf.size()) {
                        const char* fn = reinterpret_cast<const char*>(buf.data() + nameOff + 2);
                        size_t maxLen = std::min<size_t>(128, buf.size() - (nameOff + 2));
                        size_t fnLen = strnlen(fn, maxLen);
                        if (fnLen > 0 && fnLen < 128) {
                            apis.insert(std::string(fn, fnLen));
                        }
                    }
                }
                thunkOff += (uint32_t)step;
            }
            impOff += sizeof(IMAGE_IMPORT_DESCRIPTOR);
        }

        auto has = [&](const char* a) { return apis.count(a) > 0; };

        bool allocRemote = has("VirtualAllocEx") || has("NtAllocateVirtualMemory") || has("ZwAllocateVirtualMemory");
        bool writeRemote = has("WriteProcessMemory") || has("NtWriteVirtualMemory") || has("ZwWriteVirtualMemory");
        bool execRemote  = has("CreateRemoteThread") || has("CreateRemoteThreadEx") || has("NtUnmapViewOfSection") ||
                           has("SetThreadContext") || has("QueueUserAPC") || has("NtQueueApcThread");

        if (allocRemote && writeRemote && execRemote) {
            res.has_injector_imports = true;
            res.notable_imports.push_back("RunPE/APC Injection IAT");
        }

        bool hvncDesk = (has("CreateDesktopA") || has("CreateDesktopW")) && has("SetThreadDesktop");
        bool screenCap = has("PrintWindow") || has("BitBlt") || has("D3D11CreateDevice");
        if (hvncDesk && screenCap) {
            res.has_rat_spy_imports = true;
            res.notable_imports.push_back("HVNC + Screen Capture IAT");
        }

        bool webcamOrMic = has("capCreateCaptureWindowA") || has("capCreateCaptureWindowW") || has("waveInOpen");
        if (webcamOrMic) {
            res.has_rat_spy_imports = true;
            res.notable_imports.push_back("Webcam/Audio Surveillance IAT");
        }

        const std::string sHookA = XOR_A("SetWindowsHookExA");
        const std::string sHookW = XOR_A("SetWindowsHookExW");
        bool hook = has(sHookA.c_str()) || has(sHookW.c_str()) || has("GetAsyncKeyState");
        bool clipOrSleep = has("AddClipboardFormatListener") || has("GetClipboardData") || has("SetThreadExecutionState");
        if (hook && clipOrSleep) {
            res.has_rat_spy_imports = true;
            res.notable_imports.push_back("Keylogger/Clipboard IAT");
        }

        const std::string sCritProc = XOR_A("RtlSetProcessIsCritical");
        const std::string sBlockIn = XOR_A("BlockInput");
        if (has(sCritProc.c_str())) {
            res.has_critical_proc_import = true;
            res.notable_imports.push_back("Critical-Process Flag IAT");
        }

        bool inputLock = has(sBlockIn.c_str()) ||
                         ((has(sHookA.c_str()) || has(sHookW.c_str())) &&
                          (has("ClipCursor") || has("SwapMouseButton") || has("SystemParametersInfoA") || has("SystemParametersInfoW")));
        bool uiSuppress = (has("FindWindowA") || has("FindWindowW")) && has("ShowWindow");
        bool killOrCrit = has("TerminateProcess") || has(sCritProc.c_str()) ||
                          has("ExitWindowsEx") || has("InitiateSystemShutdownExW");
        if (inputLock && (uiSuppress || killOrCrit)) {
            res.has_winlocker_imports = true;
            res.notable_imports.push_back("Winlocker Input-Hook/Lock IAT");
        }
    }

    {
        std::lock_guard<std::mutex> lk(g_pe_mutex);
        if (g_pe_cache.size() >= 4096) g_pe_cache.clear();
        g_pe_cache[cacheKey] = res;
    }
    return res;
}

}
