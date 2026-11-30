#pragma once

#include <windows.h>
#include <array>
#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace antirat {

template <size_t N, uint8_t K>
struct XorLitA {
    std::array<uint8_t, (N > 1 ? N - 1 : 1)> buf{};
    constexpr XorLitA(const char (&s)[N]) {
        for (size_t i = 0; i + 1 < N; ++i) {
            buf[i] = static_cast<uint8_t>(s[i]) ^ static_cast<uint8_t>(K + (i * 13U));
        }
    }
    std::string str() const {
        if constexpr (N <= 1) return {};
        std::string out(N - 1, '\0');
        volatile uint8_t vk = K;
        uint8_t base = vk;
        for (size_t i = 0; i < N - 1; ++i) {
            out[i] = static_cast<char>(buf[i] ^ static_cast<uint8_t>(base + (i * 13U)));
        }
        return out;
    }
};

template <size_t N, uint16_t K>
struct XorLitW {
    std::array<uint16_t, (N > 1 ? N - 1 : 1)> buf{};
    constexpr XorLitW(const wchar_t (&s)[N]) {
        for (size_t i = 0; i + 1 < N; ++i) {
            buf[i] = static_cast<uint16_t>(s[i]) ^ static_cast<uint16_t>(K + (i * 29U));
        }
    }
    std::wstring str() const {
        if constexpr (N <= 1) return {};
        std::wstring out(N - 1, L'\0');
        volatile uint16_t vk = K;
        uint16_t base = vk;
        for (size_t i = 0; i < N - 1; ++i) {
            out[i] = static_cast<wchar_t>(buf[i] ^ static_cast<uint16_t>(base + (i * 29U)));
        }
        return out;
    }
};

#define XOR_A(s) ([]() -> std::string { \
    static constexpr ::antirat::XorLitA<sizeof(s), static_cast<uint8_t>(((__COUNTER__ * 37U) + (sizeof(s) * 19U) + 0x5AU) & 0xFFU)> x(s); \
    return x.str(); \
}())

#define XOR_W(s) ([]() -> std::wstring { \
    static constexpr ::antirat::XorLitW<sizeof(s) / sizeof(wchar_t), static_cast<uint16_t>(((__COUNTER__ * 43U) + (sizeof(s) * 23U) + 0x5A3CU) & 0xFFFFU)> x(s); \
    return x.str(); \
}())

enum class Severity : int {
    LOW = 1,
    MEDIUM = 2,
    HIGH = 3,
    CRITICAL = 4
};

inline const char* SeverityToString(Severity s) {
    switch (s) {
        case Severity::LOW:      return "LOW";
        case Severity::MEDIUM:   return "MEDIUM";
        case Severity::HIGH:     return "HIGH";
        case Severity::CRITICAL: return "CRITICAL";
    }
    return "UNKNOWN";
}

enum class Category {
    MEMORY_INJECTION,
    HVNC_HIDDEN_DESKTOP,
    RAT_MUTEX_OR_PIPE,
    AMSI_ETW_BYPASS,
    CRITICAL_PROC_BSOD,
    RAT_BEHAVIOR_FUSION,
    STRUCTURAL_INVARIANT,
    PE_HEURISTIC,
    YARA_MATCH,
    NETWORK_C2,
    DEFENDER_TAMPER,
    SYSTEM_POLICY_SABOTAGE,
    RAT_STAGING_ARTIFACT,
    WMI_SUBSCRIPTION,
    COM_UAC_HIJACK,
    REGISTRY_PERSIST,
    SERVICE_PERSIST,
    STARTUP_FILE,
    SCHEDULED_TASK,
    USB_WORM_LNK,
    HOSTS_HIJACK,
    BOOTKIT_INTEGRITY,
    WINLOCKER_THREAT
};

inline const char* CategoryToString(Category c) {
    switch (c) {
        case Category::MEMORY_INJECTION:       return "rat_mem_injection";
        case Category::HVNC_HIDDEN_DESKTOP:    return "hvnc_hidden_desktop";
        case Category::RAT_MUTEX_OR_PIPE:      return "rat_mutex_or_pipe";
        case Category::AMSI_ETW_BYPASS:        return "amsi_etw_bypass";
        case Category::CRITICAL_PROC_BSOD:     return "critical_proc_bsod";
        case Category::RAT_BEHAVIOR_FUSION:    return "rat_behavior_fusion";
        case Category::STRUCTURAL_INVARIANT:   return "rat_structural_crypto";
        case Category::PE_HEURISTIC:           return "rat_pe_crypter";
        case Category::YARA_MATCH:             return "rat_yara_match";
        case Category::NETWORK_C2:             return "rat_network_c2";
        case Category::DEFENDER_TAMPER:        return "defender_tamper";
        case Category::SYSTEM_POLICY_SABOTAGE: return "uac_or_defender_sabotage";
        case Category::RAT_STAGING_ARTIFACT:   return "rat_artifact_drop";
        case Category::WMI_SUBSCRIPTION:       return "wmi_rat_persist";
        case Category::COM_UAC_HIJACK:         return "com_or_uac_hijack";
        case Category::REGISTRY_PERSIST:       return "registry_persist";
        case Category::SERVICE_PERSIST:        return "service_persist";
        case Category::STARTUP_FILE:           return "startup_file";
        case Category::SCHEDULED_TASK:         return "scheduled_task";
        case Category::USB_WORM_LNK:           return "usb_worm_lnk";
        case Category::HOSTS_HIJACK:           return "hosts_hijack";
        case Category::BOOTKIT_INTEGRITY:      return "bootkit_integrity";
        case Category::WINLOCKER_THREAT:       return "winlocker_threat";
    }
    return "unknown";
}

enum class TrustStatus {
    TRUSTED_MICROSOFT,
    TRUSTED_THIRD_PARTY,
    UNSIGNED,
    INVALID_SIGNATURE,
    FILE_NOT_FOUND
};

inline const char* TrustToString(TrustStatus t) {
    switch (t) {
        case TrustStatus::TRUSTED_MICROSOFT:   return "Signed (Microsoft)";
        case TrustStatus::TRUSTED_THIRD_PARTY: return "Signed (Trusted Vendor)";
        case TrustStatus::UNSIGNED:            return "Unsigned";
        case TrustStatus::INVALID_SIGNATURE:   return "Invalid/Tampered Signature";
        case TrustStatus::FILE_NOT_FOUND:      return "Missing File";
    }
    return "Unknown";
}

struct Finding {
    Category category;
    Severity severity;
    std::string family;
    std::string target;
    std::string reason;

    uint32_t pid = 0;
    std::wstring file_path;
    std::wstring secondary_file_path;
    std::wstring reg_hive;
    std::wstring reg_subkey;
    std::wstring reg_value;
    std::wstring reg_restore_default;
    std::optional<uint32_t> reg_restore_dword;
    bool reg_delete_entire_key = false;
    std::wstring wmi_object_path;
    std::wstring service_name;
    std::wstring task_name;
    std::wstring defender_excl_kind;
    std::wstring defender_excl_val;
    std::wstring unhide_dir_path;
    std::wstring dumped_mem_path;
    std::vector<std::string> bad_hosts_lines;
    bool boot_reboot_needed = false;
    std::wstring boot_repair_action;
};

struct PEAnalysis {
    bool is_valid_pe = false;
    bool is_64bit = false;
    bool is_dotnet = false;
    bool has_koivm_section = false;
    bool has_bloated_overlay = false;
    uint64_t overlay_size = 0;
    uint64_t core_pe_size = 0;
    double max_section_entropy = 0.0;
    std::string high_entropy_section;
    bool has_rwx_section = false;
    bool has_injector_imports = false;
    bool has_rat_spy_imports = false;
    bool has_critical_proc_import = false;
    bool has_winlocker_imports = false;
    uint32_t entry_point_rva = 0;
    std::vector<std::string> notable_imports;
    TrustStatus trust = TrustStatus::UNSIGNED;
};

std::string WideToUtf8(const std::wstring& w);
std::wstring Utf8ToWide(const std::string& s);
std::wstring ToLowerW(std::wstring s);
std::string ToLowerA(std::string s);
bool EnableDebugPrivilege();
bool IsProcessElevated();
std::wstring ExpandEnvW(const std::wstring& input);
std::wstring ExtractExecutableFromCommandW(const std::wstring& cmd);
bool IsUserWritableSuspiciousPath(const std::wstring& path);
bool IsLegitWindowsSystemPath(const std::wstring& path);
bool IsOwnExecutableFile(const std::filesystem::path& path);
std::string Sha256Bytes(const uint8_t* data, size_t len);
std::string Sha256File(const std::filesystem::path& p);
bool HttpDownloadToFile(const std::wstring& url, const std::filesystem::path& dest);
std::string JsonEscape(const std::string& s);
std::wstring ParseLnkTargetStatic(const std::filesystem::path& lnk_path);
bool UnhookLocalNtdll();
std::vector<std::filesystem::path> EnumerateUserProfileDirs();
std::shared_ptr<const std::vector<uint8_t>> ReadFileBytesCached(const std::filesystem::path& path, size_t max_bytes = 32ULL * 1024 * 1024);

}
