#include "yara_lite.hpp"
#include <algorithm>
#include <cctype>
#include <cstring>
#include <fstream>
#include <mutex>
#include <sstream>
#include <unordered_map>

namespace antirat {

namespace {

int HexVal(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

inline bool IsWordChar(uint8_t b) {
    return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_';
}

inline uint8_t FoldAscii(uint8_t b) {
    return (b >= 'A' && b <= 'Z') ? (uint8_t)(b + 32) : b;
}

std::string StripYaraComments(const std::string& src) {
    std::string out;
    out.reserve(src.size());
    bool inStr = false;
    for (size_t i = 0; i < src.size(); ++i) {
        if (src[i] == '"') {
            size_t bs = 0;
            for (size_t k = i; k > 0 && src[k - 1] == '\\'; --k) bs++;
            if (bs % 2 == 0) inStr = !inStr;
            out.push_back(src[i]);
            continue;
        }
        if (!inStr && i + 1 < src.size()) {
            if (src[i] == '/' && src[i + 1] == '*') {
                size_t end = src.find("*/", i + 2);
                if (end == std::string::npos) break;
                i = end + 1;
                out.push_back(' ');
                continue;
            }
            if (src[i] == '/' && src[i + 1] == '/') {
                while (i < src.size() && src[i] != '\n') ++i;
                out.push_back('\n');
                continue;
            }
        }
        out.push_back(src[i]);
    }
    return out;
}

std::string UnescapeYaraString(const std::string& raw) {
    std::string out;
    out.reserve(raw.size());
    for (size_t i = 0; i < raw.size(); ++i) {
        if (raw[i] == '\\' && i + 1 < raw.size()) {
            char n = raw[++i];
            switch (n) {
                case '\\': out.push_back('\\'); break;
                case '"':  out.push_back('"'); break;
                case 'n':  out.push_back('\n'); break;
                case 'r':  out.push_back('\r'); break;
                case 't':  out.push_back('\t'); break;
                case '0':  out.push_back('\0'); break;
                case 'x':
                    if (i + 2 < raw.size()) {
                        int h1 = HexVal(raw[i + 1]), h2 = HexVal(raw[i + 2]);
                        if (h1 >= 0 && h2 >= 0) {
                            out.push_back((char)((h1 << 4) | h2));
                            i += 2;
                            break;
                        }
                    }
                    out.push_back('x');
                    break;
                default:
                    out.push_back(n);
                    break;
            }
        } else {
            out.push_back(raw[i]);
        }
    }
    return out;
}

std::vector<ByteMask> ParseHexBody(const std::string& body) {
    std::vector<ByteMask> out;
    size_t i = 0;
    while (i < body.size()) {
        while (i < body.size() && std::isspace((unsigned char)body[i])) ++i;
        if (i >= body.size()) break;

        if (body[i] == '[') {
            size_t close = body.find(']', i + 1);
            if (close == std::string::npos) break;
            std::string inside = body.substr(i + 1, close - i - 1);
            int jump = std::atoi(inside.c_str());
            if (jump > 0 && jump <= 2048) {
                for (int k = 0; k < jump; ++k) out.push_back({0, 0});
            }
            i = close + 1;
            continue;
        }

        if (i + 1 < body.size()) {
            char c1 = body[i], c2 = body[i + 1];
            if (c1 == '?' && c2 == '?') {
                out.push_back({0, 0});
                i += 2;
                continue;
            }
            if (c1 == '?' && HexVal(c2) >= 0) {
                out.push_back({(uint8_t)HexVal(c2), 0x0F});
                i += 2;
                continue;
            }
            if (HexVal(c1) >= 0 && c2 == '?') {
                out.push_back({(uint8_t)(HexVal(c1) << 4), 0xF0});
                i += 2;
                continue;
            }
            if (HexVal(c1) >= 0 && HexVal(c2) >= 0) {
                out.push_back({(uint8_t)((HexVal(c1) << 4) | HexVal(c2)), 0xFF});
                i += 2;
                continue;
            }
        }
        ++i;
    }
    return out;
}

int ByteRarityScore(uint8_t b) {
    if (b == 0x00 || b == 0xFF || b == 0xCC) return 1;
    if (b == 0x48 || b == 0x8B || b == 0x89 || b == 0x55 || b == 0x83 || b == 0xEC || b == 0x24) return 2;
    if (b == 0x20 || b == 0x65 || b == 0x61 || b == 0x74 || b == 0x6F || b == 0x6E) return 3;
    return 10;
}

bool MatchByteMasks(const uint8_t* hay, size_t hayLen, const std::vector<ByteMask>& pat) {
    size_t plen = pat.size();
    if (plen == 0 || hayLen < plen) return false;

    size_t anchorIdx = plen;
    int bestScore = -1;
    for (size_t i = 0; i < plen; ++i) {
        if (pat[i].mask == 0xFF) {
            int sc = ByteRarityScore(pat[i].value);
            if (sc > bestScore) {
                bestScore = sc;
                anchorIdx = i;
                if (sc == 10) break;
            }
        }
    }

    size_t limit = hayLen - plen;
    if (anchorIdx < plen) {
        uint8_t anchorByte = pat[anchorIdx].value;
        size_t pos = anchorIdx;
        size_t maxAnchorPos = limit + anchorIdx;
        while (pos <= maxAnchorPos) {
            const void* found = std::memchr(hay + pos, anchorByte, (maxAnchorPos - pos) + 1);
            if (!found) return false;
            size_t matchAnchor = static_cast<const uint8_t*>(found) - hay;
            size_t start = matchAnchor - anchorIdx;
            bool ok = true;
            for (size_t k = 0; k < plen; ++k) {
                if ((hay[start + k] & pat[k].mask) != pat[k].value) {
                    ok = false;
                    break;
                }
            }
            if (ok) return true;
            pos = matchAnchor + 1;
        }
        return false;
    }

    for (size_t start = 0; start <= limit; ++start) {
        bool ok = true;
        for (size_t k = 0; k < plen; ++k) {
            if ((hay[start + k] & pat[k].mask) != pat[k].value) {
                ok = false;
                break;
            }
        }
        if (ok) return true;
    }
    return false;
}

bool MatchAsciiString(const uint8_t* hay, size_t hayLen, const std::string& needle, bool nocase, bool fullword) {
    size_t nlen = needle.size();
    if (nlen == 0 || hayLen < nlen) return false;
    size_t limit = hayLen - nlen;

    if (!nocase) {
        uint8_t first = (uint8_t)needle[0];
        size_t pos = 0;
        while (pos <= limit) {
            const void* found = std::memchr(hay + pos, first, (limit - pos) + 1);
            if (!found) return false;
            size_t idx = static_cast<const uint8_t*>(found) - hay;
            if (std::memcmp(hay + idx, needle.data(), nlen) == 0) {
                bool leftOk  = !fullword || idx == 0 || !IsWordChar(hay[idx - 1]);
                bool rightOk = !fullword || (idx + nlen >= hayLen) || !IsWordChar(hay[idx + nlen]);
                if (leftOk && rightOk) return true;
            }
            pos = idx + 1;
        }
        return false;
    }

    uint8_t lastFold = FoldAscii((uint8_t)needle[nlen - 1]);
    size_t shift[256];
    for (size_t i = 0; i < 256; ++i) shift[i] = nlen;
    for (size_t i = 0; i + 1 < nlen; ++i) {
        uint8_t lo = FoldAscii((uint8_t)needle[i]);
        size_t step = nlen - 1 - i;
        shift[lo] = step;
        if (lo >= 'a' && lo <= 'z') shift[lo - 32] = step;
    }

    size_t idx = 0;
    while (idx <= limit) {
        uint8_t lastB = hay[idx + nlen - 1];
        if (FoldAscii(lastB) == lastFold) {
            bool ok = true;
            for (size_t k = 0; k + 1 < nlen; ++k) {
                if (FoldAscii(hay[idx + k]) != FoldAscii((uint8_t)needle[k])) {
                    ok = false;
                    break;
                }
            }
            if (ok) {
                bool leftOk  = !fullword || idx == 0 || !IsWordChar(hay[idx - 1]);
                bool rightOk = !fullword || (idx + nlen >= hayLen) || !IsWordChar(hay[idx + nlen]);
                if (leftOk && rightOk) return true;
            }
        }
        idx += shift[lastB];
    }
    return false;
}

bool MatchWideString(const uint8_t* hay, size_t hayLen, const std::string& needle, bool nocase, bool fullword) {
    size_t wlen = needle.size() * 2;
    if (wlen == 0 || hayLen < wlen) return false;
    size_t limit = hayLen - wlen;

    if (!nocase) {
        uint8_t first = (uint8_t)needle[0];
        size_t pos = 0;
        while (pos <= limit) {
            const void* found = std::memchr(hay + pos, first, (limit - pos) + 1);
            if (!found) return false;
            size_t idx = static_cast<const uint8_t*>(found) - hay;
            if (hay[idx + 1] == 0) {
                bool ok = true;
                for (size_t k = 1; k < needle.size(); ++k) {
                    if (hay[idx + k * 2] != (uint8_t)needle[k] || hay[idx + k * 2 + 1] != 0) {
                        ok = false;
                        break;
                    }
                }
                if (ok) {
                    bool leftOk  = !fullword || idx < 2 || !(hay[idx - 1] == 0 && IsWordChar(hay[idx - 2]));
                    bool rightOk = !fullword || (idx + wlen + 1 >= hayLen) || !(hay[idx + wlen + 1] == 0 && IsWordChar(hay[idx + wlen]));
                    if (leftOk && rightOk) return true;
                }
            }
            pos = idx + 1;
        }
        return false;
    }

    size_t shift[256];
    for (size_t i = 0; i < 256; ++i) shift[i] = wlen;
    for (size_t j = 0; j + 1 < wlen; ++j) {
        size_t step = wlen - 1 - j;
        if ((j & 1) == 0) {
            uint8_t lo = FoldAscii((uint8_t)needle[j / 2]);
            shift[lo] = step;
            if (lo >= 'a' && lo <= 'z') shift[lo - 32] = step;
        } else {
            shift[0] = step;
        }
    }

    size_t idx = 0;
    while (idx <= limit) {
        uint8_t lastB = hay[idx + wlen - 1];
        if (lastB == 0) {
            bool ok = true;
            for (size_t k = 0; k < needle.size(); ++k) {
                if (hay[idx + k * 2 + 1] != 0 || FoldAscii(hay[idx + k * 2]) != FoldAscii((uint8_t)needle[k])) {
                    ok = false;
                    break;
                }
            }
            if (ok) {
                bool leftOk  = !fullword || idx < 2 || !(hay[idx - 1] == 0 && IsWordChar(hay[idx - 2]));
                bool rightOk = !fullword || (idx + wlen + 1 >= hayLen) || !(hay[idx + wlen + 1] == 0 && IsWordChar(hay[idx + wlen]));
                if (leftOk && rightOk) return true;
            }
        }
        idx += shift[lastB];
    }
    return false;
}

bool MatchPattern(const uint8_t* data, size_t len, const YaraPattern& p) {
    if (!p.is_text) {
        return MatchByteMasks(data, len, p.hex_bytes);
    }
    if (p.match_ascii && MatchAsciiString(data, len, p.raw_text, p.nocase, p.fullword)) {
        return true;
    }
    if (p.match_wide && MatchWideString(data, len, p.raw_text, p.nocase, p.fullword)) {
        return true;
    }
    return false;
}

class ConditionEval {
public:
    ConditionEval(const std::string& expr,
                  const std::vector<YaraPattern>& patterns,
                  const std::vector<bool>& matched,
                  const uint8_t* data,
                  size_t len,
                  bool is_mem)
        : expr_(expr), patterns_(patterns), matched_(matched), data_(data), len_(len), is_mem_(is_mem) {}

    bool Evaluate() {
        pos_ = 0;
        depth_ = 0;
        return ParseOr();
    }

private:
    const std::string& expr_;
    const std::vector<YaraPattern>& patterns_;
    const std::vector<bool>& matched_;
    const uint8_t* data_;
    size_t len_;
    bool is_mem_;
    size_t pos_ = 0;
    int depth_ = 0;

    void SkipWs() {
        while (pos_ < expr_.size() && std::isspace((unsigned char)expr_[pos_])) ++pos_;
    }

    bool MatchKeyword(const char* kw) {
        SkipWs();
        size_t klen = std::strlen(kw);
        if (pos_ + klen > expr_.size()) return false;
        for (size_t i = 0; i < klen; ++i) {
            if (std::tolower((unsigned char)expr_[pos_ + i]) != kw[i]) return false;
        }
        if (pos_ + klen < expr_.size() && IsWordChar((uint8_t)expr_[pos_ + klen])) return false;
        pos_ += klen;
        return true;
    }

    std::string ReadToken() {
        SkipWs();
        size_t start = pos_;
        while (pos_ < expr_.size() && !std::isspace((unsigned char)expr_[pos_]) &&
               expr_[pos_] != '(' && expr_[pos_] != ')' && expr_[pos_] != ',') {
            ++pos_;
        }
        return expr_.substr(start, pos_ - start);
    }

    bool ParseOr() {
        bool left = ParseAnd();
        while (MatchKeyword("or")) {
            bool right = ParseAnd();
            left = left || right;
        }
        return left;
    }

    bool ParseAnd() {
        bool left = ParseUnary();
        while (MatchKeyword("and")) {
            bool right = ParseUnary();
            left = left && right;
        }
        return left;
    }

    bool ParseUnary() {
        if (depth_ > 64) return false;
        struct DepthGuard { int& d; ~DepthGuard() { --d; } } guard{++depth_};
        SkipWs();
        if (MatchKeyword("not")) {
            return !ParseUnary();
        }
        if (pos_ < expr_.size() && expr_[pos_] == '(') {
            ++pos_;
            bool val = ParseOr();
            SkipWs();
            if (pos_ < expr_.size() && expr_[pos_] == ')') ++pos_;
            return val;
        }
        return ParseAtom();
    }

    bool EvalOfSet(int reqCount, const std::vector<std::string>& specs) {
        int total = 0, hits = 0;
        for (size_t i = 0; i < patterns_.size(); ++i) {
            bool inGroup = false;
            for (const auto& sp : specs) {
                if (sp == "them") {
                    inGroup = true;
                    break;
                } else if (!sp.empty() && sp.back() == '*') {
                    std::string pfx = sp.substr(0, sp.size() - 1);
                    if (patterns_[i].id.rfind(pfx, 0) == 0) { inGroup = true; break; }
                } else if (patterns_[i].id == sp) {
                    inGroup = true;
                    break;
                }
            }
            if (inGroup) {
                total++;
                if (matched_[i]) hits++;
            }
        }
        if (total == 0) return false;
        if (reqCount == -1) return hits == total;
        return hits >= reqCount;
    }

    bool ParseAtom() {
        SkipWs();
        if (pos_ >= expr_.size()) return false;

        if (expr_[pos_] == '$') {
            std::string var = ReadToken();
            if (MatchKeyword("at")) {
                ReadToken();
            }
            for (size_t i = 0; i < patterns_.size(); ++i) {
                if (patterns_[i].id == var) return matched_[i];
            }
            return false;
        }

        size_t saved = pos_;
        std::string tok = ReadToken();
        std::string lowTok = ToLowerA(tok);

        if (lowTok.rfind("uint16", 0) == 0 || lowTok.rfind("uint32", 0) == 0) {
            int pdepth = 0;
            pos_ = saved + 6;
            while (pos_ < expr_.size()) {
                if (expr_[pos_] == '(') pdepth++;
                else if (expr_[pos_] == ')') {
                    pdepth--;
                    if (pdepth <= 0) { ++pos_; break; }
                }
                ++pos_;
            }
            SkipWs();
            if (pos_ + 1 < expr_.size() && (expr_[pos_] == '=' || expr_[pos_] == '!')) pos_ += 2;
            ReadToken();

            if (is_mem_) return true;
            if (lowTok == "uint16") {
                return len_ >= 2 && data_[0] == 'M' && data_[1] == 'Z';
            }
            if (len_ >= 0x40 && data_[0] == 'M' && data_[1] == 'Z') {
                uint32_t lfanew = 0;
                std::memcpy(&lfanew, data_ + 0x3C, sizeof(uint32_t));
                if (lfanew <= len_ - 4) {
                    uint32_t peSig = 0;
                    std::memcpy(&peSig, data_ + lfanew, sizeof(uint32_t));
                    return peSig == 0x00004550u;
                }
            }
            return false;
        }

        if (lowTok == "filesize") {
            std::string op = ReadToken();
            std::string limStr = ReadToken();
            uint64_t mult = 1;
            std::string llow = ToLowerA(limStr);
            if (llow.find("mb") != std::string::npos) mult = 1024ULL * 1024ULL;
            else if (llow.find("kb") != std::string::npos) mult = 1024ULL;
            uint64_t lim = static_cast<uint64_t>(std::max<long long>(0, std::atoll(limStr.c_str()))) * mult;
            if (is_mem_) return true;
            if (op == "<" || op == "<=") return len_ <= lim;
            if (op == ">" || op == ">=") return len_ >= lim;
            return true;
        }

        if (lowTok == "all" || lowTok == "any" || (!lowTok.empty() && std::isdigit((unsigned char)lowTok[0]))) {
            int req = 1;
            if (lowTok == "all") req = -1;
            else if (lowTok == "any") req = 1;
            else req = std::max(1, std::atoi(lowTok.c_str()));

            if (MatchKeyword("of")) {
                SkipWs();
                std::vector<std::string> specs;
                if (pos_ < expr_.size() && expr_[pos_] == '(') {
                    ++pos_;
                    while (pos_ < expr_.size() && expr_[pos_] != ')') {
                        SkipWs();
                        if (pos_ < expr_.size() && expr_[pos_] == ',') { ++pos_; continue; }
                        std::string item = ReadToken();
                        if (!item.empty()) specs.push_back(item);
                        SkipWs();
                        if (pos_ < expr_.size() && expr_[pos_] == ',') ++pos_;
                    }
                    if (pos_ < expr_.size() && expr_[pos_] == ')') ++pos_;
                } else {
                    specs.push_back(ReadToken());
                }
                return EvalOfSet(req, specs);
            }
        }

        return false;
    }
};

}

YaraEngine::YaraEngine() {
    LoadBuiltinFallbackRules();
}

void YaraEngine::LoadBuiltinFallbackRules() {
    YaraRule r;
    r.name = "Builtin_AntiRAT_SelfTest_Implant";
    r.threat_name = "AntiRAT.SelfTest.Beacon";
    r.severity = Severity::CRITICAL;
    YaraPattern p;
    p.id = "$s1";
    p.is_text = true;
    p.raw_text = "ANTIRAT_SELFTEST_MALWARE_BEACON_V2";
    p.match_ascii = true;
    r.patterns.push_back(p);
    r.condition_expr = "any of them";
    rules_.push_back(r);
}

size_t YaraEngine::LoadRulesFromDirectory(const std::filesystem::path& dir) {
    if (!std::filesystem::exists(dir)) return 0;
    size_t before = rules_.size();
    for (const auto& entry : std::filesystem::directory_iterator(dir)) {
        if (entry.is_regular_file() && entry.path().extension() == ".yar") {
            ParseRuleFile(entry.path());
        }
    }
    return rules_.size() - before;
}

bool YaraEngine::ParseRuleFile(const std::filesystem::path& file) {
    std::ifstream in(file, std::ios::binary | std::ios::ate);
    if (!in) return false;
    std::streamsize fsz = in.tellg();
    if (fsz <= 0 || fsz > 8 * 1024 * 1024) return false;
    in.seekg(0, std::ios::beg);

    std::string rawContent((size_t)fsz, '\0');
    if (!in.read(rawContent.data(), fsz)) return false;
    std::string content = StripYaraComments(rawContent);
    size_t pos = 0;

    while (true) {
        size_t rpos = content.find("rule ", pos);
        if (rpos == std::string::npos) break;
        if (rpos > 0 && content[rpos - 1] != '\n' && content[rpos - 1] != '\r' && content[rpos - 1] != ' ') {
            pos = rpos + 5;
            continue;
        }

        size_t openBrace = content.find('{', rpos);
        if (openBrace == std::string::npos) break;

        std::string header = content.substr(rpos + 5, openBrace - (rpos + 5));
        std::istringstream hss(header);
        std::string ruleName;
        hss >> ruleName;
        if (!ruleName.empty() && ruleName.back() == ':') ruleName.pop_back();

        int depth = 1;
        bool inQuotes = false;
        size_t i = openBrace + 1;
        for (; i < content.size() && depth > 0; ++i) {
            if (content[i] == '"') {
                size_t bs = 0;
                for (size_t k = i; k > 0 && content[k - 1] == '\\'; --k) bs++;
                if (bs % 2 == 0) inQuotes = !inQuotes;
            }
            if (!inQuotes) {
                if (content[i] == '{') depth++;
                else if (content[i] == '}') depth--;
            }
        }
        if (depth != 0) break;
        std::string body = content.substr(openBrace + 1, (i - 1) - (openBrace + 1));
        pos = i;

        YaraRule rule;
        rule.name = ruleName;
        rule.threat_name = ruleName;
        rule.source_file = WideToUtf8(file.filename().wstring());

        enum Section { NONE, META, STRINGS, CONDITION } sec = NONE;
        std::istringstream lines(body);
        std::string line;
        std::string condAccum;

        while (std::getline(lines, line)) {
            std::string trimmed = line;
            while (!trimmed.empty() && std::isspace((unsigned char)trimmed.front())) trimmed.erase(trimmed.begin());
            while (!trimmed.empty() && std::isspace((unsigned char)trimmed.back())) trimmed.pop_back();
            if (trimmed.empty()) continue;

            if (trimmed == "meta:") { sec = META; continue; }
            if (trimmed == "strings:") { sec = STRINGS; continue; }
            if (trimmed == "condition:") { sec = CONDITION; continue; }

            if (sec == META) {
                if (trimmed.rfind("threat_name", 0) == 0 || trimmed.rfind("malware_family", 0) == 0) {
                    size_t q1 = trimmed.find('"'), q2 = trimmed.rfind('"');
                    if (q1 != std::string::npos && q2 > q1) {
                        rule.threat_name = trimmed.substr(q1 + 1, q2 - q1 - 1);
                    }
                } else if (trimmed.rfind("last_modified", 0) == 0 || trimmed.rfind("date", 0) == 0 || trimmed.rfind("creation_date", 0) == 0) {
                    size_t q1 = trimmed.find('"'), q2 = trimmed.rfind('"');
                    if (q1 != std::string::npos && q2 > q1) {
                        std::string dt = trimmed.substr(q1 + 1, q2 - q1 - 1);
                        if (rule.date_str == "2026" || trimmed.rfind("last_modified", 0) == 0 || trimmed.rfind("date", 0) == 0) {
                            rule.date_str = dt;
                        }
                    }
                } else if (trimmed.rfind("severity", 0) == 0) {
                    if (trimmed.find("CRITICAL") != std::string::npos) {
                        rule.severity = Severity::CRITICAL;
                    } else {
                        size_t eq = trimmed.find('=');
                        if (eq != std::string::npos) {
                            int sev = std::atoi(trimmed.substr(eq + 1).c_str());
                            rule.severity = (sev >= 80) ? Severity::CRITICAL : Severity::HIGH;
                        }
                    }
                }
            } else if (sec == STRINGS) {
                if (trimmed[0] != '$') continue;
                size_t eq = trimmed.find('=');
                if (eq == std::string::npos) continue;
                std::string id = trimmed.substr(0, eq);
                while (!id.empty() && std::isspace((unsigned char)id.back())) id.pop_back();

                std::string rhs = trimmed.substr(eq + 1);
                while (!rhs.empty() && std::isspace((unsigned char)rhs.front())) rhs.erase(rhs.begin());

                YaraPattern pat;
                pat.id = id;

                if (!rhs.empty() && rhs[0] == '{') {
                    size_t rb = rhs.rfind('}');
                    if (rb != std::string::npos) {
                        pat.is_text = false;
                        pat.hex_bytes = ParseHexBody(rhs.substr(1, rb - 1));
                        if (!pat.hex_bytes.empty()) rule.patterns.push_back(pat);
                    }
                } else if (!rhs.empty() && rhs[0] == '"') {
                    size_t qend = std::string::npos;
                    for (size_t k = 1; k < rhs.size(); ++k) {
                        if (rhs[k] == '"') {
                            size_t bs = 0;
                            for (size_t b = k; b > 0 && rhs[b - 1] == '\\'; --b) bs++;
                            if (bs % 2 == 0) { qend = k; break; }
                        }
                    }
                    if (qend != std::string::npos) {
                        pat.is_text = true;
                        pat.raw_text = UnescapeYaraString(rhs.substr(1, qend - 1));
                        std::string mods = ToLowerA(rhs.substr(qend + 1));
                        bool hasAscii = mods.find("ascii") != std::string::npos;
                        bool hasWide  = mods.find("wide") != std::string::npos;
                        pat.match_ascii = hasAscii || !hasWide;
                        pat.match_wide  = hasWide;
                        pat.nocase      = mods.find("nocase") != std::string::npos;
                        pat.fullword    = mods.find("fullword") != std::string::npos;
                        if (!pat.raw_text.empty()) rule.patterns.push_back(pat);
                    }
                }
            } else if (sec == CONDITION) {
                condAccum += " " + trimmed;
            }
        }

        if (!rule.patterns.empty() && !condAccum.empty()) {
            rule.condition_expr = std::move(condAccum);
            rules_.push_back(std::move(rule));
        }
    }
    return true;
}

std::vector<YaraMatchResult> YaraEngine::ScanBuffer(const uint8_t* data, size_t len, bool is_memory_region) const {
    std::vector<YaraMatchResult> results;
    if (!data || len == 0) return results;

    for (const auto& rule : rules_) {
        std::vector<bool> matched(rule.patterns.size(), false);
        bool anyMatched = false;
        for (size_t i = 0; i < rule.patterns.size(); ++i) {
            if (MatchPattern(data, len, rule.patterns[i])) {
                matched[i] = true;
                anyMatched = true;
            }
        }
        if (!anyMatched) continue;

        ConditionEval evaluator(rule.condition_expr, rule.patterns, matched, data, len, is_memory_region);
        if (evaluator.Evaluate()) {
            results.push_back({rule.name, rule.threat_name, rule.severity});
        }
    }
    return results;
}

std::vector<YaraMatchResult> YaraEngine::ScanFile(const std::filesystem::path& path, size_t max_mb) const {
    static std::mutex s_file_cache_mtx;
    static std::unordered_map<std::wstring, std::vector<YaraMatchResult>> s_file_cache;
    std::wstring key = ToLowerW(path.wstring()) + L"|" + std::to_wstring(rules_.size());
    {
        std::lock_guard<std::mutex> lk(s_file_cache_mtx);
        auto it = s_file_cache.find(key);
        if (it != s_file_cache.end()) return it->second;
    }

    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) return {};
    std::streamsize totalSz = f.tellg();
    if (totalSz <= 0) return {};
    f.seekg(0, std::ios::beg);

    size_t readBytes = static_cast<size_t>(std::min<uint64_t>((uint64_t)totalSz, (uint64_t)max_mb * 1024ULL * 1024ULL));

    if ((uint64_t)totalSz > 4 * 1024 * 1024) {
        std::vector<uint8_t> hdr(4096);
        if (f.read(reinterpret_cast<char*>(hdr.data()), 4096)) {
            IMAGE_DOS_HEADER dos{};
            std::memcpy(&dos, hdr.data(), sizeof(dos));
            if (dos.e_magic == IMAGE_DOS_SIGNATURE && dos.e_lfanew > 0 &&
                (size_t)dos.e_lfanew <= hdr.size() - sizeof(IMAGE_NT_HEADERS64)) {
                uint32_t peSig = 0;
                std::memcpy(&peSig, hdr.data() + dos.e_lfanew, sizeof(peSig));
                if (peSig == IMAGE_NT_SIGNATURE) {
                    IMAGE_FILE_HEADER fh{};
                    std::memcpy(&fh, hdr.data() + dos.e_lfanew + 4, sizeof(fh));
                    size_t secOff = (size_t)dos.e_lfanew + 4 + sizeof(IMAGE_FILE_HEADER) + fh.SizeOfOptionalHeader;
                    if (fh.NumberOfSections <= 64 && secOff + (size_t)fh.NumberOfSections * sizeof(IMAGE_SECTION_HEADER) <= hdr.size()) {
                        const auto* secs = reinterpret_cast<const IMAGE_SECTION_HEADER*>(hdr.data() + secOff);
                        uint64_t peEnd = 0;
                        for (uint16_t s = 0; s < fh.NumberOfSections; ++s) {
                            uint64_t e = (uint64_t)secs[s].PointerToRawData + secs[s].SizeOfRawData;
                            if (e > peEnd) peEnd = e;
                        }
                        if (peEnd > 0 && peEnd < (uint64_t)totalSz && ((uint64_t)totalSz - peEnd) >= 4 * 1024 * 1024) {
                            readBytes = static_cast<size_t>(std::min<uint64_t>(peEnd, (uint64_t)max_mb * 1024ULL * 1024ULL));
                        }
                    }
                }
            }
        }
        f.clear();
        f.seekg(0, std::ios::beg);
    }

    std::vector<uint8_t> buf(readBytes);
    if (!f.read(reinterpret_cast<char*>(buf.data()), readBytes)) return {};
    auto res = ScanBuffer(buf.data(), buf.size(), false);
    {
        std::lock_guard<std::mutex> lk(s_file_cache_mtx);
        s_file_cache[key] = res;
    }
    return res;
}

size_t YaraEngine::UpdateRulesFromCloud(const std::filesystem::path& rules_dir) {
    static const std::vector<std::wstring> files = {
        L"Windows_Trojan_Remcos.yar",
        L"Windows_Trojan_AveMaria.yar",
        L"Windows_Trojan_DarkGate.yar",
        L"Windows_Trojan_DCRat.yar",
        L"Windows_Trojan_Njrat.yar",
        L"Multi_Trojan_SparkRat.yar",
        L"Windows_Trojan_XWorm.yar",
        L"Windows_Trojan_Arechclient2.yar",
        L"Windows_Trojan_Havoc.yar",
        L"Windows_Trojan_BruteRatel.yar",
        L"Multi_Trojan_Mythic.yar",
        L"Windows_Trojan_PlugX.yar",
        L"Windows_Trojan_GoldenGh0st.yar",
        L"Windows_Trojan_Supper.yar",
        L"Windows_Trojan_STRRAT.yar",
        L"Windows_Trojan_MimicRat.yar"
    };
    const std::wstring base = L"https://raw.githubusercontent.com/elastic/protections-artifacts/main/yara/rules/";
    size_t okCount = 0;
    for (const auto& fn : files) {
        if (HttpDownloadToFile(base + fn, rules_dir / fn)) {
            okCount++;
        }
    }
    return okCount;
}

}
