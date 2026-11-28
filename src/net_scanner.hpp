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
    std::vector<Finding> ScanActiveConnections(std::unordered_set<uint32_t>* out_external_pids = nullptr) const;
    static bool UpdateC2FeedsFromCloud(const std::filesystem::path& dest_file);

private:
    std::unordered_set<std::string> bad_ips_;
};

}
