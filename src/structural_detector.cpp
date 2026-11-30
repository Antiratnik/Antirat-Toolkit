#include "structural_detector.hpp"
#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <fstream>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace antirat {

namespace {

bool ContainsBytes(const uint8_t* hay, size_t hayLen, const uint8_t* needle, size_t nLen, size_t* outOff = nullptr) {
    if (!hay || !needle || nLen == 0 || hayLen < nLen) return false;
    size_t limit = hayLen - nLen;
    size_t pos = 0;
    while (pos <= limit) {
        const void* p = std::memchr(hay + pos, needle[0], (limit - pos) + 1);
        if (!p) return false;
        size_t idx = static_cast<const uint8_t*>(p) - hay;
        if (std::memcmp(hay + idx, needle, nLen) == 0) {
            if (outOff) *outOff = idx;
            return true;
        }
        pos = idx + 1;
    }
    return false;
}

bool ContainsAscii(const uint8_t* hay, size_t hayLen, const std::string& s) {
    return ContainsBytes(hay, hayLen, reinterpret_cast<const uint8_t*>(s.data()), s.size());
}

bool ContainsWideAscii(const uint8_t* hay, size_t hayLen, const char* s) {
    size_t slen = std::strlen(s);
    if (slen == 0 || hayLen < slen * 2) return false;
    std::vector<uint8_t> w(slen * 2);
    for (size_t i = 0; i < slen; ++i) {
        w[i * 2] = static_cast<uint8_t>(s[i]);
        w[i * 2 + 1] = 0;
    }
    return ContainsBytes(hay, hayLen, w.data(), w.size());
}

bool ContainsWideAscii(const uint8_t* hay, size_t hayLen, const std::string& s) {
    return ContainsWideAscii(hay, hayLen, s.c_str());
}

StructuralHit CheckX509RatCertificates(const uint8_t* data, size_t len) {
    static constexpr uint8_t kOidCommonName[5] = {0x06, 0x03, 0x55, 0x04, 0x03};
    struct CertSig {
        std::string cn;
        const char* family;
    };
    static const std::vector<CertSig> kSigs = {
        {XOR_A("AsyncRAT Server"), "Windows.RAT.AsyncRAT"},
        {XOR_A("Quasar Server"), "Windows.RAT.QuasarRAT"},
        {XOR_A("Pulsar Server"), "Windows.RAT.Pulsar"},
        {XOR_A("VenomRAT"), "Windows.RAT.VenomRAT"},
        {XOR_A("Venom Server"), "Windows.RAT.VenomRAT"},
        {XOR_A("DcRat Server"), "Windows.RAT.DCRat"},
        {XOR_A("DcRat"), "Windows.RAT.DCRat"},
        {XOR_A("Liberix_Server"), "Windows.RAT.Liberium"},
        {XOR_A("PureHVNC"), "Windows.RAT.PureHVNC"},
        {XOR_A("PureCoder"), "Windows.RAT.PureHVNC"},
        {XOR_A("PureRAT Agent"), "Windows.RAT.PureRAT"},
        {XOR_A("WorldWind"), "Windows.RAT.WorldWind"},
        {XOR_A("Orcus Server"), "Windows.RAT.Orcus"},
        {XOR_A("BoratRat"), "Windows.RAT.BoratRAT"},
        {XOR_A("Kurwa bobr"), "Windows.RAT.WebRAT_Salat"}
    };

    if (len < 16) return {};
    size_t limit = len - 8;
    size_t pos = 0;
    const std::string kLib1 = XOR_A("liberium");
    const std::string kLib2 = XOR_A("liberix");
    while (pos <= limit) {
        const void* p = std::memchr(data + pos, 0x06, (limit - pos) + 1);
        if (!p) break;
        size_t idx = static_cast<const uint8_t*>(p) - data;
        if (idx + 8 <= len && std::memcmp(data + idx, kOidCommonName, 5) == 0) {
            uint8_t strTag = data[idx + 5];
            uint8_t strLen = data[idx + 6];
            if ((strTag == 0x0C || strTag == 0x13 || strTag == 0x16) &&
                strLen >= 5 && strLen <= 48 && idx + 7 + strLen <= len) {
                std::string cnVal(reinterpret_cast<const char*>(data + idx + 7), strLen);
                for (const auto& sig : kSigs) {
                    if (cnVal == sig.cn) {
                        return {true, sig.family, "Встроенный TLS-сертификат управления RAT (X.509 CN=" + cnVal + ")"};
                    }
                }
                std::string cnLow = ToLowerA(cnVal);
                if (cnLow.find(kLib1) != std::string::npos || cnLow.find(kLib2) != std::string::npos) {
                    return {true, "Windows.RAT.Liberium", "Встроенный TLS-сертификат управления RAT (X.509 CN=" + cnVal + ")"};
                }
            }
        }
        pos = idx + 1;
    }
    return {};
}

uint32_t SafeRvaToOff(uint32_t rva, const IMAGE_SECTION_HEADER* secs, uint16_t nsec, size_t bufLen) {
    for (uint16_t i = 0; i < nsec; ++i) {
        uint64_t va = secs[i].VirtualAddress;
        uint64_t rawSz = secs[i].SizeOfRawData;
        uint64_t virtSz = secs[i].Misc.VirtualSize;
        uint64_t span = std::max(rawSz, virtSz);
        if (rva >= va && (uint64_t)rva < va + span) {
            uint64_t off = (uint64_t)secs[i].PointerToRawData + ((uint64_t)rva - va);
            if (off < bufLen) return static_cast<uint32_t>(off);
        }
    }
    return 0;
}

std::vector<uint8_t> Rc4Crypt(const uint8_t* key, size_t keyLen, const uint8_t* src, size_t srcLen) {
    std::array<uint8_t, 256> s{};
    for (size_t i = 0; i < 256; ++i) s[i] = static_cast<uint8_t>(i);
    uint8_t j = 0;
    for (size_t i = 0; i < 256; ++i) {
        j = static_cast<uint8_t>(j + s[i] + key[i % keyLen]);
        std::swap(s[i], s[j]);
    }
    std::vector<uint8_t> out(srcLen);
    uint8_t x = 0, y = 0;
    for (size_t k = 0; k < srcLen; ++k) {
        x = static_cast<uint8_t>(x + 1);
        y = static_cast<uint8_t>(y + s[x]);
        std::swap(s[x], s[y]);
        out[k] = src[k] ^ s[static_cast<uint8_t>(s[x] + s[y])];
    }
    return out;
}

std::string ExtractValidHostPort(const std::vector<uint8_t>& dec) {
    std::string cur;
    for (uint8_t b : dec) {
        if (b >= 0x21 && b <= 0x7E && b != '|' && b != ';') {
            cur.push_back(static_cast<char>(b));
        } else {
            size_t colon = cur.find(':');
            if (colon != std::string::npos && colon >= 4 && colon + 2 <= cur.size() && cur.size() <= 96) {
                std::string host = cur.substr(0, colon);
                std::string portStr = cur.substr(colon + 1);
                bool hostOk = host.find('.') != std::string::npos &&
                              std::all_of(host.begin(), host.end(), [](unsigned char c) {
                                  return std::isalnum(c) || c == '.' || c == '-';
                              });
                bool portOk = portStr.size() >= 2 && portStr.size() <= 5 &&
                              std::all_of(portStr.begin(), portStr.end(), [](unsigned char c) {
                                  return std::isdigit(c);
                              });
                if (hostOk && portOk) {
                    int p = std::atoi(portStr.c_str());
                    if (p > 0 && p <= 65535) return cur;
                }
            }
            cur.clear();
        }
    }
    return {};
}

StructuralHit CheckRemcosRc4SettingsResource(const uint8_t* data, size_t len) {
    if (len < 0x200 || data[0] != 'M' || data[1] != 'Z') return {};
    uint32_t lfanew = 0;
    std::memcpy(&lfanew, data + 0x3C, sizeof(uint32_t));
    if (lfanew < 0x40 || lfanew > len - sizeof(IMAGE_NT_HEADERS64)) return {};

    uint32_t peSig = 0;
    std::memcpy(&peSig, data + lfanew, sizeof(uint32_t));
    if (peSig != IMAGE_NT_SIGNATURE) return {};

    IMAGE_FILE_HEADER fh{};
    std::memcpy(&fh, data + lfanew + 4, sizeof(fh));
    uint16_t magic = 0;
    std::memcpy(&magic, data + lfanew + 4 + sizeof(fh), sizeof(magic));

    uint32_t rsrcRva = 0, rsrcSz = 0;
    size_t secTableOff = 0;
    if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        IMAGE_NT_HEADERS64 nt{};
        std::memcpy(&nt, data + lfanew, sizeof(nt));
        if (nt.OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_RESOURCE) return {};
        rsrcRva = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress;
        rsrcSz  = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].Size;
        secTableOff = lfanew + 4 + sizeof(IMAGE_FILE_HEADER) + fh.SizeOfOptionalHeader;
    } else if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        IMAGE_NT_HEADERS32 nt{};
        std::memcpy(&nt, data + lfanew, sizeof(nt));
        if (nt.OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_RESOURCE) return {};
        rsrcRva = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress;
        rsrcSz  = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].Size;
        secTableOff = lfanew + 4 + sizeof(IMAGE_FILE_HEADER) + fh.SizeOfOptionalHeader;
    } else {
        return {};
    }

    if (rsrcRva == 0 || rsrcSz < sizeof(IMAGE_RESOURCE_DIRECTORY) || fh.NumberOfSections > 32) return {};
    if (secTableOff + (size_t)fh.NumberOfSections * sizeof(IMAGE_SECTION_HEADER) > len) return {};

    const auto* secs = reinterpret_cast<const IMAGE_SECTION_HEADER*>(data + secTableOff);
    uint32_t rsrcBase = SafeRvaToOff(rsrcRva, secs, fh.NumberOfSections, len);
    if (rsrcBase == 0 || rsrcBase + sizeof(IMAGE_RESOURCE_DIRECTORY) > len) return {};

    auto readDir = [&](uint32_t relOff, IMAGE_RESOURCE_DIRECTORY& outDir) -> bool {
        if ((uint64_t)rsrcBase + relOff + sizeof(IMAGE_RESOURCE_DIRECTORY) > len) return false;
        std::memcpy(&outDir, data + rsrcBase + relOff, sizeof(outDir));
        return true;
    };

    auto matchResourceNameSettings = [&](uint32_t nameOffset) -> bool {
        uint32_t off = nameOffset & 0x7FFFFFFFu;
        if ((uint64_t)rsrcBase + off + 2 + 16 > len) return false;
        uint16_t wlen = 0;
        std::memcpy(&wlen, data + rsrcBase + off, sizeof(wlen));
        if (wlen != 8) return false;
        static constexpr wchar_t kSettings[8] = {L'S', L'E', L'T', L'T', L'I', L'N', L'G', L'S'};
        return std::memcmp(data + rsrcBase + off + 2, kSettings, 16) == 0;
    };

    IMAGE_RESOURCE_DIRECTORY root{};
    if (!readDir(0, root)) return {};
    uint32_t rootCount = (uint32_t)root.NumberOfNamedEntries + root.NumberOfIdEntries;
    if (rootCount > 128) return {};

    for (uint32_t i = 0; i < rootCount; ++i) {
        uint64_t eOff = (uint64_t)rsrcBase + sizeof(IMAGE_RESOURCE_DIRECTORY) + i * sizeof(IMAGE_RESOURCE_DIRECTORY_ENTRY);
        if (eOff + sizeof(IMAGE_RESOURCE_DIRECTORY_ENTRY) > len) break;
        IMAGE_RESOURCE_DIRECTORY_ENTRY e1{};
        std::memcpy(&e1, data + eOff, sizeof(e1));
        if (e1.NameIsString || e1.Id != 10 || !e1.DataIsDirectory) continue;

        IMAGE_RESOURCE_DIRECTORY dir2{};
        uint32_t off2 = e1.OffsetToDirectory;
        if (!readDir(off2, dir2)) continue;
        uint32_t c2 = (uint32_t)dir2.NumberOfNamedEntries + dir2.NumberOfIdEntries;
        if (c2 > 128) continue;

        for (uint32_t j = 0; j < c2; ++j) {
            uint64_t e2Off = (uint64_t)rsrcBase + off2 + sizeof(IMAGE_RESOURCE_DIRECTORY) + j * sizeof(IMAGE_RESOURCE_DIRECTORY_ENTRY);
            if (e2Off + sizeof(IMAGE_RESOURCE_DIRECTORY_ENTRY) > len) break;
            IMAGE_RESOURCE_DIRECTORY_ENTRY e2{};
            std::memcpy(&e2, data + e2Off, sizeof(e2));
            if (!e2.NameIsString || !e2.DataIsDirectory || !matchResourceNameSettings(e2.Name)) continue;

            IMAGE_RESOURCE_DIRECTORY dir3{};
            uint32_t off3 = e2.OffsetToDirectory;
            if (!readDir(off3, dir3)) continue;
            uint32_t c3 = (uint32_t)dir3.NumberOfNamedEntries + dir3.NumberOfIdEntries;
            if (c3 == 0 || c3 > 16) continue;

            uint64_t e3Off = (uint64_t)rsrcBase + off3 + sizeof(IMAGE_RESOURCE_DIRECTORY);
            if (e3Off + sizeof(IMAGE_RESOURCE_DIRECTORY_ENTRY) > len) continue;
            IMAGE_RESOURCE_DIRECTORY_ENTRY e3{};
            std::memcpy(&e3, data + e3Off, sizeof(e3));
            if (e3.DataIsDirectory) continue;

            if ((uint64_t)rsrcBase + e3.OffsetToData + sizeof(IMAGE_RESOURCE_DATA_ENTRY) > len) continue;
            IMAGE_RESOURCE_DATA_ENTRY dataEntry{};
            std::memcpy(&dataEntry, data + rsrcBase + e3.OffsetToData, sizeof(dataEntry));

            uint32_t payloadOff = SafeRvaToOff(dataEntry.OffsetToData, secs, fh.NumberOfSections, len);
            uint32_t payloadSz  = dataEntry.Size;
            if (payloadOff == 0 || payloadSz < 24 || payloadSz > 16384 || (uint64_t)payloadOff + payloadSz > len) continue;

            const uint8_t* blob = data + payloadOff;
            uint8_t keyLen = blob[0];
            if (keyLen == 0 || keyLen > 64 || (size_t)1 + keyLen + 16 > payloadSz) continue;
            auto dec = Rc4Crypt(blob + 1, keyLen, blob + 1 + keyLen, payloadSz - 1 - keyLen);
            std::string c2Addr = ExtractValidHostPort(dec);
            if (!c2Addr.empty()) {
                return {true, "Windows.RAT.Remcos",
                        "Расшифрован криптоконтейнер SETTINGS (Remcos RC4, C2: " + c2Addr + ")"};
            }
        }
    }
    return {};
}

StructuralHit CheckDotNetMetadataInvariants(const uint8_t* data, size_t len) {
    static constexpr uint8_t kBsjb[4] = {'B', 'S', 'J', 'B'};
    static constexpr uint8_t kAsyncSalt[32] = {
        0xBF, 0xEB, 0x1E, 0x56, 0xFB, 0xCD, 0x97, 0x3B,
        0xB2, 0x19, 0x02, 0x24, 0x30, 0xA5, 0x78, 0x43,
        0x00, 0x3D, 0x56, 0x44, 0xD2, 0x1E, 0x62, 0xB9,
        0xD4, 0xF1, 0x80, 0xE7, 0xE6, 0xC3, 0x39, 0x41
    };

    size_t bsjbOff = 0;
    if (!ContainsBytes(data, len, kBsjb, 4, &bsjbOff)) return {};
    if (bsjbOff + 32 > len) return {};

    uint32_t verLen = 0;
    std::memcpy(&verLen, data + bsjbOff + 12, sizeof(verLen));
    if (verLen == 0 || verLen > 256 || bsjbOff + 16 + verLen + 4 > len) return {};

    uint16_t streamCount = 0;
    std::memcpy(&streamCount, data + bsjbOff + 16 + verLen + 2, sizeof(streamCount));
    if (streamCount < 2 || streamCount > 16) return {};

    if (ContainsBytes(data, len, kAsyncSalt, sizeof(kAsyncSalt))) {
        return {true, "Windows.RAT.Async_Venom_Quasar_Pulsar",
                "Метаданные .NET CLR (BSJB) содержат криптографическую соль PBKDF2 семейства AsyncRAT/Quasar/Pulsar"};
    }

    if (ContainsWideAscii(data, len, XOR_A("<Xwormmm>")) ||
        ContainsWideAscii(data, len, XOR_A("<XWormmm>")) ||
        (ContainsWideAscii(data, len, XOR_A("StartDDos")) && ContainsWideAscii(data, len, XOR_A("savePlugin"))) ||
        (ContainsAscii(data, len, XOR_A("AlgorithmAES")) && ContainsAscii(data, len, XOR_A("AES_Encryptor")) && ContainsAscii(data, len, XOR_A("AES_Decryptor")))) {
        return {true, "Windows.RAT.XWorm",
                "В потоке метаданных .NET обнаружен протокол или шифратор конфигурации XWorm RAT"};
    }

    if (ContainsWideAscii(data, len, XOR_A("HVNC_REPLY_MESSAGE")) ||
        (ContainsWideAscii(data, len, XOR_A("Pac_ket")) && ContainsWideAscii(data, len, XOR_A("sendPlugin")))) {
        return {true, "Windows.RAT.AsyncRAT_VenomRAT",
                "В потоке строк #US сборки .NET обнаружен сериализатор команд AsyncRAT/VenomRAT"};
    }

    if (ContainsWideAscii(data, len, XOR_A("OpenRatInst")) &&
        (ContainsWideAscii(data, len, XOR_A("OpenRatCam")) ||
         ContainsWideAscii(data, len, XOR_A("OpenRatDisp")) ||
         (ContainsWideAscii(data, len, XOR_A("fun_msgbox")) && ContainsWideAscii(data, len, XOR_A("fun_taskbar"))))) {
        return {true, "Windows.RAT.OpenRAT",
                "В потоке метаданных .NET обнаружены артефакты протокола и мьютекса OpenRAT"};
    }

    if (ContainsWideAscii(data, len, XOR_A("Local\\WinHostService_")) ||
        ContainsWideAscii(data, len, XOR_A("BatRat_SecKey_")) ||
        (ContainsAscii(data, len, XOR_A("Stealer.Salsa.")) &&
         (ContainsWideAscii(data, len, XOR_A("HostProcessSvchost")) || ContainsWideAscii(data, len, XOR_A("X-Rat-Token"))))) {
        return {true, "Windows.RAT.Bat_sRAT_Salsa",
                "В потоке метаданных .NET обнаружены маркеры целевого RAT-семейства"};
    }

    static const uint8_t kVanishFibKey[8] = {0x01, 0x02, 0x03, 0x05, 0x08, 0x0D, 0x15, 0x22};
    static constexpr uint8_t kVanishAmsiXor[8] = {
        0xB8 ^ 0x5A, 0x57 ^ 0x5A, 0x00 ^ 0x5A, 0x07 ^ 0x5A,
        0x80 ^ 0x5A, 0xC2 ^ 0x5A, 0x18 ^ 0x5A, 0x00 ^ 0x5A
    };
    uint8_t vanishAmsi[8]{};
    volatile uint8_t vanishKey = 0x5A;
    uint8_t vkAmsi = vanishKey;
    for (size_t i = 0; i < sizeof(vanishAmsi); ++i) vanishAmsi[i] = kVanishAmsiXor[i] ^ vkAmsi;
    if (ContainsBytes(data, len, kVanishFibKey, sizeof(kVanishFibKey)) &&
        ContainsBytes(data, len, vanishAmsi, sizeof(vanishAmsi)) &&
        ContainsWideAscii(data, len, XOR_A("vboxservice")) &&
        ContainsWideAscii(data, len, XOR_A("dnspy"))) {
        return {true, "Windows.RAT.VanishCrypter_Stub",
                "В сборке .NET обнаружен загрузчик Vanish Cryptor с таблицей Фибоначчи и патчем AMSI"};
    }

    if (ContainsWideAscii(data, len, XOR_A("amsi.dll")) &&
        ContainsWideAscii(data, len, XOR_A("AmsiScanBuffer")) &&
        ContainsAscii(data, len, XOR_A("VirtualProtect")) &&
        ContainsAscii(data, len, XOR_A("AesManaged")) &&
        ContainsAscii(data, len, XOR_A("GZipStream")) &&
        ContainsAscii(data, len, XOR_A("WriteByte"))) {
        return {true, "Windows.RAT.Loader.AmsiAesGzip",
                "В сборке .NET обнаружен криптозагрузчик AES+GZip с динамическим патчем AMSI"};
    }

    size_t pos = bsjbOff + 16 + verLen + 4;
    size_t usOff = 0;
    size_t usSz = 0;
    for (uint16_t s = 0; s < streamCount; ++s) {
        if (pos + 12 > len) break;
        uint32_t sRelOff = 0;
        uint32_t sLen = 0;
        std::memcpy(&sRelOff, data + pos, 4);
        std::memcpy(&sLen, data + pos + 4, 4);
        pos += 8;
        size_t nameStart = pos;
        while (pos < len && data[pos] != 0 && (pos - nameStart) < 32) ++pos;
        if (pos >= len) break;
        std::string sName(reinterpret_cast<const char*>(data + nameStart), pos - nameStart);
        pos = (pos + 4) & ~static_cast<size_t>(3);
        if (sName == "#US" && bsjbOff + sRelOff < len && sLen > 8 && bsjbOff + sRelOff + sLen <= len) {
            usOff = bsjbOff + sRelOff;
            usSz = sLen;
        }
    }

    if (usOff != 0 && usSz > 16) {
        std::vector<std::string> asciiStrings;
        std::vector<std::string> perm95;
        size_t p = 1;
        while (p < usSz && asciiStrings.size() < 512) {
            uint8_t b0 = data[usOff + p];
            if (b0 == 0) {
                ++p;
                continue;
            }
            uint32_t blobLen = 0;
            if ((b0 & 0x80) == 0) {
                blobLen = b0;
                ++p;
            } else if ((b0 & 0xC0) == 0x80) {
                if (p + 1 >= usSz) break;
                blobLen = ((uint32_t)(b0 & 0x3F) << 8) | data[usOff + p + 1];
                p += 2;
            } else if ((b0 & 0xE0) == 0xC0) {
                if (p + 3 >= usSz) break;
                blobLen = ((uint32_t)(b0 & 0x1F) << 24) | ((uint32_t)data[usOff + p + 1] << 16) |
                          ((uint32_t)data[usOff + p + 2] << 8) | data[usOff + p + 3];
                p += 4;
            } else {
                break;
            }
            if (blobLen <= 1 || p + blobLen > usSz) {
                p += blobLen;
                continue;
            }
            uint32_t byteCount = blobLen - 1;
            if ((byteCount % 2) == 0 && byteCount <= 512) {
                size_t chCount = byteCount / 2;
                std::string s;
                s.reserve(chCount);
                bool allPrintAscii = true;
                for (size_t k = 0; k < chCount; ++k) {
                    uint8_t lo = data[usOff + p + k * 2];
                    uint8_t hi = data[usOff + p + k * 2 + 1];
                    if (hi != 0 || lo < 0x20 || lo > 0x7E) {
                        allPrintAscii = false;
                        break;
                    }
                    s.push_back(static_cast<char>(lo));
                }
                if (allPrintAscii && !s.empty()) {
                    if (s.size() == 95 && perm95.size() < 6) {
                        std::array<bool, 95> seen{};
                        bool isPerm = true;
                        for (unsigned char c : s) {
                            size_t idx = c - 0x20;
                            if (seen[idx]) {
                                isPerm = false;
                                break;
                            }
                            seen[idx] = true;
                        }
                        if (isPerm) perm95.push_back(s);
                    } else {
                        asciiStrings.push_back(std::move(s));
                    }
                }
            }
            p += blobLen;
        }

        if (perm95.size() >= 2) {
            for (size_t i = 0; i < perm95.size(); ++i) {
                for (size_t j = 0; j < perm95.size(); ++j) {
                    if (i == j) continue;
                    std::array<char, 128> lut{};
                    for (int c = 0; c < 128; ++c) lut[c] = static_cast<char>(c);
                    for (size_t k = 0; k < 95; ++k) {
                        lut[static_cast<unsigned char>(perm95[i][k])] = perm95[j][k];
                    }

                    bool hasAmsi = false;
                    bool hasEtw = false;
                    bool hasRatMarker = false;
                    std::string foundC2;

                    size_t checkCount = std::min<size_t>(asciiStrings.size(), 240);
                    for (size_t idx = 0; idx < checkCount; ++idx) {
                        const auto& enc = asciiStrings[idx];
                        std::string dec;
                        dec.resize(enc.size());
                        for (size_t c = 0; c < enc.size(); ++c) {
                            unsigned char ch = static_cast<unsigned char>(enc[c]);
                            dec[c] = (ch < 128) ? lut[ch] : enc[c];
                        }
                        if (dec == XOR_A("AmsiScanBuffer")) hasAmsi = true;
                        else if (dec == XOR_A("EtwEventWrite")) hasEtw = true;
                        else if (dec == XOR_A("AppInit_DLLs") || dec == XOR_A("SaveInvoke") || dec == XOR_A("Plugin.Plugin") ||
                                 dec == XOR_A("Software\\gogoduck") || dec.find(XOR_A("xdwd")) != std::string::npos) {
                            hasRatMarker = true;
                        }
                        if (foundC2.empty() && dec.find(':') != std::string::npos && dec.size() >= 7 && dec.size() <= 80) {
                            std::vector<uint8_t> tmp(dec.begin(), dec.end());
                            tmp.push_back(0);
                            foundC2 = ExtractValidHostPort(tmp);
                        }
                    }

                    if ((hasAmsi && hasEtw && hasRatMarker) || (hasRatMarker && !foundC2.empty() && (hasAmsi || hasEtw))) {
                        std::string msg = "Декодирована моноалфавитная обфускация .NET #US импланта Liberium RAT";
                        if (!foundC2.empty()) msg += " (C2: " + foundC2 + ")";
                        return {true, "Windows.RAT.Liberium", msg};
                    }
                }
            }
        }
    }

    return {};
}

StructuralHit CheckNativeRootkitDll(const uint8_t* data, size_t len) {
    if (len < 0x400) return {};
    if (ContainsAscii(data, len, XOR_A(".0Dev")) &&
        ContainsAscii(data, len, XOR_A("NtQuerySystemInformation")) &&
        (ContainsAscii(data, len, XOR_A("ZwQueryDirectoryFile")) || ContainsAscii(data, len, XOR_A("NtQueryDirectoryFile")))) {
        return {true, "Windows.Rootkit.Liberium_r77",
                "Модуль пользовательского руткита (r77-перехват системного перечисления процессов и файлов)"};
    }
    if ((ContainsWideAscii(data, len, XOR_A("Global\\GomoRat_U")) || ContainsWideAscii(data, len, XOR_A("Local\\GomoRat_UM")) ||
         ContainsAscii(data, len, XOR_A("JunkKit.dll"))) &&
        (ContainsAscii(data, len, XOR_A("NtQuerySystemInf")) || ContainsAscii(data, len, XOR_A("NtQueryDirectory")))) {
        return {true, "Windows.Rootkit.GomoRAT_JunkKit",
                "Нативный руткит GomoRAT / LiberiumRecode (shared-memory перехват API)"};
    }
    return {};
}

StructuralHit CheckGomoRatAndMbrMarkers(const uint8_t* data, size_t len) {
    if (len < 512) return {};
    if ((ContainsAscii(data, len, XOR_A("Client.Helper.JunkKit")) || ContainsAscii(data, len, XOR_A("Client.Helper.AsmiAndETW"))) ||
        ContainsWideAscii(data, len, XOR_A("GomoRat_UM2")) || ContainsWideAscii(data, len, XOR_A("GomoRat_ExplorerReset")) ||
        (ContainsAscii(data, len, XOR_A("J0in3r.BitmapDecoder")) && ContainsAscii(data, len, XOR_A("J0in3r.Caesars")))) {
        return {true, "Windows.RAT.GomoRAT_LiberiumRecode",
                "Обнаружен имплант или дроппер семейства GomoRAT v2.0 / LiberiumRecode"};
    }
    const std::string sPd0 = XOR_A("\\\\.\\PhysicalDrive0");
    if (len < 1024 * 1024 &&
        (ContainsAscii(data, len, sPd0) || ContainsWideAscii(data, len, sPd0)) &&
        ContainsAscii(data, len, XOR_A("WriteFile")) &&
        (ContainsAscii(data, len, XOR_A("RtlAdjustPrivilege")) || ContainsAscii(data, len, XOR_A("ExitWindowsEx")))) {
        return {true, "Windows.Trojan.Winlocker",
                "Прямой перезаписчик загрузочного сектора PhysicalDrive0 (MBR-локер / вайпер)"};
    }
    return {};
}

StructuralHit CheckWinlockerBehaviorMarkers(const uint8_t* data, size_t len) {
    if (len < 512) return {};
    auto hasAny = [&](const std::string& s) {
        return ContainsAscii(data, len, s) || ContainsWideAscii(data, len, s);
    };

    if (ContainsAscii(data, len, XOR_A("UXCFG001")) &&
        (ContainsAscii(data, len, XOR_A("UXWAV001")) || ContainsAscii(data, len, XOR_A("UXIMG001")) ||
         hasAny(XOR_A("ux-cfg-v1|ojb-2026|desk")) || hasAny(XOR_A("zelya.guard.v3|2026|bench")) ||
         hasAny(XOR_A("Global\\CatCryptMutex")))) {
        return {true, "Windows.Trojan.Winlocker",
                "Встроенный шифрованный оверлей UXCFG001 семейства UxLocker / Zelya / CatLocker"};
    }

    if ((hasAny(XOR_A("Service UXCryptor started.")) || hasAny(XOR_A("M0reT1me-Cryptor")) || hasAny(XOR_A("BIBORAN-Cryptor"))) &&
        (hasAny(XOR_A("* Windows blocked!")) || hasAny(XOR_A("$unlocker_id.ux-cryptobytes")) || hasAny(XOR_A("Memory section at address 0x0424")))) {
        return {true, "Windows.Trojan.Winlocker",
                "Блокировщик экрана семейства UxCryptor / BIBORAN-Cryptor"};
    }

    bool hasInputHook = hasAny(XOR_A("BlockInput")) || hasAny(XOR_A("WH_KEYBOARD_LL")) || hasAny(XOR_A("SetWindowsHookEx"));
    bool hasShellHide = hasAny(XOR_A("Shell_TrayWnd")) || (hasAny(XOR_A("taskmgr")) && hasAny(XOR_A("DisableTaskMgr")));
    bool hasPolicySabotage = hasAny(XOR_A("DisableTaskMgr")) || hasAny(XOR_A("DisableRegistryTools")) ||
                             hasAny(XOR_A("DisableCMD")) || hasAny(XOR_A("CurrentVersion\\Winlogon"));
    bool hasCritical = hasAny(XOR_A("RtlSetProcessIsCritical")) || hasAny(XOR_A("BreakOnTermination"));
    bool hasLockMsg = hasAny(XOR_A("Windows blocked")) || hasAny(XOR_A("Windows is locked")) ||
                      hasAny(XOR_A("Your PC is locked")) || hasAny(XOR_A("unlock code")) ||
                      hasAny(XOR_A("enter pin")) || hasAny(XOR_A("Enter password to unlock")) ||
                      hasAny(XOR_A("CatCrypt")) || hasAny(XOR_A("LockWorkstation"));

    int buckets = (hasInputHook ? 1 : 0) + (hasShellHide ? 1 : 0) +
                  (hasPolicySabotage ? 1 : 0) + (hasCritical ? 1 : 0) + (hasLockMsg ? 1 : 0);
    if (((hasLockMsg && buckets >= 3) || buckets >= 4) &&
        (hasInputHook || hasCritical) && (hasPolicySabotage || hasShellHide || hasCritical || hasLockMsg)) {
        return {true, "Windows.Trojan.Winlocker",
                "Поведенческий профиль блокировщика экрана (подавление оболочки/политик + перехват/критический статус)"};
    }
    return {};
}

StructuralHit CheckGoPclntabImplant(const uint8_t* data, size_t len) {
    static constexpr uint8_t kGo120Magic[6] = {0xF1, 0xFF, 0xFF, 0xFF, 0x00, 0x00};
    static constexpr uint8_t kGo118Magic[6] = {0xF0, 0xFF, 0xFF, 0xFF, 0x00, 0x00};

    size_t pclnOff = 0;
    bool hasPcln = ContainsBytes(data, len, kGo120Magic, 6, &pclnOff) ||
                   ContainsBytes(data, len, kGo118Magic, 6, &pclnOff);
    if (!hasPcln || pclnOff + 16 > len) return {};

    uint8_t minLc = data[pclnOff + 6];
    uint8_t ptrSz = data[pclnOff + 7];
    if ((minLc != 1 && minLc != 2 && minLc != 4) || (ptrSz != 4 && ptrSz != 8)) return {};

    struct GoRatPkg {
        std::string marker;
        const char* family;
    };
    static const std::vector<GoRatPkg> kGoRats = {
        {XOR_A("webrat-stub/"), "Windows.RAT.WebRAT_v2"},
        {XOR_A("main.acquireAppBoundMasterKey"), "Windows.RAT.WebRAT_v2"},
        {XOR_A("main.decryptAppBoundKeyCOM"), "Windows.RAT.WebRAT_v2"},
        {XOR_A("main.startAgentWatchdog"), "Windows.RAT.WebRAT_v2"},
        {XOR_A("main.runWatchdogSupervisor"), "Windows.RAT.WebRAT_v2"},
        {XOR_A("main.handleRoflWS"), "Windows.RAT.WebRAT_v2"},
        {XOR_A("salat/tsc.go"), "Windows.RAT.WebRAT_Salat"},
        {XOR_A("bishopfox/sliver/implant"), "Windows.RAT.Sliver"},
        {XOR_A("Spark/client/core"), "Windows.RAT.SparkRAT"},
        {XOR_A("AdaptixBeacon"), "Windows.RAT.AdaptixC2"}
    };

    for (const auto& g : kGoRats) {
        if (ContainsAscii(data, len, g.marker)) {
            return {true, g.family, std::string("В таблице функций Go (pclntab) обнаружен модуль RAT: ") + g.marker};
        }
    }
    return {};
}

}

StructuralHit StructuralRatDetector::AnalyzeBuffer(const uint8_t* data, size_t len, bool is_memory_region) {
    if (!data || len < 64) return {};

    if (auto certHit = CheckX509RatCertificates(data, len); certHit.matched) {
        return certHit;
    }

    if (auto dnHit = CheckDotNetMetadataInvariants(data, len); dnHit.matched) {
        return dnHit;
    }

    if (auto goHit = CheckGoPclntabImplant(data, len); goHit.matched) {
        return goHit;
    }

    if (auto rkHit = CheckNativeRootkitDll(data, len); rkHit.matched) {
        return rkHit;
    }

    if (auto gomoHit = CheckGomoRatAndMbrMarkers(data, len); gomoHit.matched) {
        return gomoHit;
    }

    if (auto wlHit = CheckWinlockerBehaviorMarkers(data, len); wlHit.matched) {
        return wlHit;
    }

    if (!is_memory_region || (data[0] == 'M' && data[1] == 'Z')) {
        if (auto rc4Hit = CheckRemcosRc4SettingsResource(data, len); rc4Hit.matched) {
            return rc4Hit;
        }
    }

    return {};
}

StructuralHit StructuralRatDetector::AnalyzeFile(const std::filesystem::path& path) {
    if (IsOwnExecutableFile(path)) return {};
    static std::mutex s_mtx;
    static std::unordered_map<std::wstring, StructuralHit> s_cache;
    std::wstring key = ToLowerW(path.wstring());
    {
        std::lock_guard<std::mutex> lk(s_mtx);
        auto it = s_cache.find(key);
        if (it != s_cache.end()) return it->second;
    }

    auto buf = ReadFileBytesCached(path, 32ULL * 1024 * 1024);
    if (!buf || buf->size() < 64) return {};

    StructuralHit res = AnalyzeBuffer(buf->data(), buf->size(), false);
    {
        std::lock_guard<std::mutex> lk(s_mtx);
        s_cache[key] = res;
    }
    return res;
}

}
