#pragma once

#include "common.hpp"
#include "yara_lite.hpp"
#include <vector>

namespace antirat {

class PersistenceScanner {
public:
    explicit PersistenceScanner(const YaraEngine& yara);

    std::vector<Finding> RunAll(bool deep_drop_scan = false) const;
    size_t ScanCustomDirectory(const std::filesystem::path& root, std::vector<Finding>& out) const;

private:
    const YaraEngine& yara_;

    void ScanRegistryAutoruns(std::vector<Finding>& out) const;
    void ScanWinlogonAndIFEO(std::vector<Finding>& out) const;
    void ScanComAndUacBypassHijacks(std::vector<Finding>& out) const;
    void ScanWebRatAndLiberiumFootprints(std::vector<Finding>& out) const;
    void ScanWmiRatSubscriptions(std::vector<Finding>& out) const;
    void ScanDefenderTampering(std::vector<Finding>& out) const;
    void ScanWindowsServices(std::vector<Finding>& out) const;
    void ScanScheduledTasksXml(std::vector<Finding>& out) const;
    void ScanStartupFolders(std::vector<Finding>& out) const;
    void ScanRemovableUsbWorms(std::vector<Finding>& out) const;
    void ScanDropDirectoriesYara(std::vector<Finding>& out) const;
    void ScanNetshPrintLsaMonitors(std::vector<Finding>& out) const;
    void ScanActiveSetupDiscordAndShortcuts(std::vector<Finding>& out) const;
    void ScanHostsFile(std::vector<Finding>& out) const;
};

}
