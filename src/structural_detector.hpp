#pragma once

#include "common.hpp"
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>

namespace antirat {

struct StructuralHit {
    bool matched = false;
    std::string family;
    std::string detail;
};

class StructuralRatDetector {
public:
    static StructuralHit AnalyzeBuffer(const uint8_t* data, size_t len, bool is_memory_region);
    static StructuralHit AnalyzeFile(const std::filesystem::path& path);
};

}
