#pragma once

#include "common.hpp"
#include <filesystem>
#include <string>
#include <unordered_set>
#include <vector>

namespace antirat {

class NetworkScanner {
public:
    size_t LoadC2IpFeed(const std::filesystem::path& feed_file);
    size_t LoadC2DomainFeed(const std::filesystem::path& domain_file);
    std::vector<Finding> ScanActiveConnections(std::unordered_set<uint32_t>* out_external_pids = nullptr) const;
    std::vector<Finding> ScanDnsCache(bool has_suspicious_local_process) const;
    static bool UpdateC2FeedsFromCloud(const std::filesystem::path& dest_file);

private:
    std::unordered_set<std::string> bad_ips_;
    std::unordered_set<std::string> bad_domains_;
};

}
