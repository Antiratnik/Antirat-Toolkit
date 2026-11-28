#pragma once

#include "common.hpp"
#include <filesystem>
#include <string>
#include <vector>

namespace antirat {

struct ByteMask {
    uint8_t value = 0;
    uint8_t mask = 0;
};

struct YaraPattern {
    std::string id;
    bool is_text = false;
    bool nocase = false;
    bool fullword = false;
    bool match_ascii = true;
    bool match_wide = false;
    std::string raw_text;
    std::vector<ByteMask> hex_bytes;
};

struct YaraRule {
    std::string name;
    std::string threat_name;
    std::string date_str = "2026";
    std::string source_file;
    Severity severity = Severity::CRITICAL;
    std::vector<YaraPattern> patterns;
    std::string condition_expr;
};

struct YaraMatchResult {
    std::string rule_name;
    std::string threat_name;
    Severity severity;
};

class YaraEngine {
public:
    YaraEngine();
    size_t LoadRulesFromDirectory(const std::filesystem::path& dir);
    bool ParseRuleFile(const std::filesystem::path& file);
    size_t RuleCount() const { return rules_.size(); }
    const std::vector<YaraRule>& Rules() const { return rules_; }

    std::vector<YaraMatchResult> ScanBuffer(const uint8_t* data, size_t len, bool is_memory_region = false) const;
    std::vector<YaraMatchResult> ScanFile(const std::filesystem::path& path, size_t max_mb = 48) const;

    static size_t UpdateRulesFromCloud(const std::filesystem::path& rules_dir);

private:
    void LoadBuiltinFallbackRules();
    std::vector<YaraRule> rules_;
};

}
