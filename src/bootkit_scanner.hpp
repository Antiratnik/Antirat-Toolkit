#pragma once

#include "common.hpp"
#include "yara_lite.hpp"
#include <vector>

namespace antirat {

struct BootBaselineStatus {
    bool tpm_available = false;
    bool secure_boot_enabled = false;
    bool test_signing_active = false;
    bool debug_mode_active = false;
    bool esp_checked = false;
    std::string tpm_boot_digest;
    std::string esp_bootmgfw_sha256;
    std::string esp_bootmgfw_auth_sha256;
    std::string win_bootmgfw_sha256;
    std::vector<std::string> pcr4_bootmgfw_auth_digests;
};

class BootkitScanner {
public:
    explicit BootkitScanner(const YaraEngine& yara) : yara_(yara) {}
    std::vector<Finding> RunAll(BootBaselineStatus* out_status = nullptr) const;
    static bool RemediateWithReboot(const std::vector<Finding>& findings,
                                    bool trigger_reboot,
                                    bool force_winre_once,
                                    std::vector<std::string>& out_logs,
                                    const YaraEngine* yara = nullptr);

private:
    const YaraEngine& yara_;
    void CheckCodeIntegrityAndSecureBoot(std::vector<Finding>& out, BootBaselineStatus& st) const;
    void CheckTpmMeasuredBoot(std::vector<Finding>& out, BootBaselineStatus& st) const;
    void CheckBcdIntegrity(std::vector<Finding>& out) const;
    void CheckEspEfiBinaries(std::vector<Finding>& out, BootBaselineStatus& st) const;
    void CheckMbrLba0(std::vector<Finding>& out) const;
    void CheckKernelDriversAndByovd(std::vector<Finding>& out) const;
    void CheckAndUpdateBaseline(std::vector<Finding>& out, const BootBaselineStatus& st) const;
};

}
