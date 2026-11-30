#pragma once

#include "common.hpp"
#include "yara_lite.hpp"
#include <filesystem>
#include <unordered_set>
#include <vector>

namespace antirat {

struct ProcessRecord {
    uint32_t pid = 0;
    uint32_t ppid = 0;
    std::wstring name;
    std::wstring full_path;
    std::wstring cmdline;
    std::wstring desktop_info;
};

class MemoryAndProcessScanner {
public:
    explicit MemoryAndProcessScanner(const YaraEngine& yara);

    std::vector<Finding> ScanAllProcesses(
        bool scan_all_memory = true,
        const std::unordered_set<uint32_t>& active_external_tcp_pids = {},
        const std::filesystem::path& dump_dir = {});

private:
    const YaraEngine& yara_;

    void InspectSingleProcess(
        const ProcessRecord& proc,
        const std::unordered_set<uint32_t>& ancestor_pids,
        const std::unordered_set<uint32_t>& topmost_fullscreen_pids,
        const std::filesystem::path& dump_dir,
        std::vector<Finding>& out,
        bool scan_memory);
};

std::vector<ProcessRecord> EnumerateProcessesWithCmdline();

}
