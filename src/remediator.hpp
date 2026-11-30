#pragma once

#include "common.hpp"
#include <filesystem>
#include <string>
#include <vector>

namespace antirat {

struct RemediationRecord {
    std::string target;
    std::string family;
    bool success = false;
    std::string detail;
};

class Remediator {
public:
    explicit Remediator(const std::filesystem::path& quarantine_dir);

    std::vector<RemediationRecord> ExecuteBatch(const std::vector<Finding>& findings);

    void PrintQuarantineList() const;
    bool RestoreById(const std::string& id, std::string& out_msg);
    bool QuarantineFile(const std::wstring& src_path, const std::string& family, std::string& msg);
    static int RepairBrokenWindowsPolicies(std::vector<std::string>& out_logs);

private:
    std::filesystem::path qdir_;
    std::filesystem::path manifest_path_;

    bool CleanRegistryFinding(const Finding& f, std::string& msg);
    bool DeleteWmiSubscription(const std::wstring& rel_path, std::string& msg);
    bool CleanDefenderExclusion(const Finding& f, std::string& msg);
    bool DeleteScheduledTask(const std::wstring& task_name, std::string& msg);
    bool UnhideUsbDirectories(const std::wstring& usb_root, std::string& msg);
    bool StopAndDeleteService(const std::wstring& svc_name, std::string& msg);
    bool CleanHostsFinding(const Finding& f, std::string& msg);
    void AppendManifestLine(const std::string& json_line);
};

}
