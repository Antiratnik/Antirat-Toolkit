#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include "net_scanner.hpp"
#include "pe_trust.hpp"
#include <fstream>
#include <map>
#include <set>
#include <sstream>

namespace antirat {

namespace {
bool IsPrivateOrLoopbackIpv4(uint32_t netOrderAddr) {
    uint32_t ip = ntohl(netOrderAddr);
    uint8_t a = (ip >> 24) & 0xFF;
    uint8_t b = (ip >> 16) & 0xFF;
    if (a == 0 || a == 127 || a == 10) return true;
    if (a == 172 && (b >= 16 && b <= 31)) return true;
    if (a == 192 && b == 168) return true;
    if (a == 169 && b == 254) return true;
    return false;
}
}

size_t NetworkScanner::LoadC2IpFeed(const std::filesystem::path& feed_file) {
    std::ifstream in(feed_file);
    if (!in) return 0;
    size_t before = bad_ips_.size();
    std::string line;
    while (std::getline(in, line)) {
        while (!line.empty() && std::isspace((unsigned char)line.front())) line.erase(line.begin());
        if (line.empty() || line[0] == '#') continue;
        std::istringstream iss(line);
        std::string ip;
        iss >> ip;
        if (!ip.empty() && std::isdigit((unsigned char)ip[0])) {
            bad_ips_.insert(ip);
        }
    }
    return bad_ips_.size() - before;
}

size_t NetworkScanner::LoadC2DomainFeed(const std::filesystem::path& domain_file) {
    std::ifstream in(domain_file);
    if (!in) return 0;
    size_t before = bad_domains_.size();
    std::string line;
    while (std::getline(in, line)) {
        while (!line.empty() && std::isspace((unsigned char)line.front())) line.erase(line.begin());
        if (line.empty() || line[0] == '#') continue;
        std::istringstream iss(line);
        std::string dom;
        iss >> dom;
        for (char& ch : dom) ch = static_cast<char>(std::tolower((unsigned char)ch));
        while (!dom.empty() && dom.back() == '.') dom.pop_back();
        if (!dom.empty() && dom.find('.') != std::string::npos) {
            bad_domains_.insert(dom);
        }
    }
    return bad_domains_.size() - before;
}

bool NetworkScanner::UpdateC2FeedsFromCloud(const std::filesystem::path& dest_file) {
    auto tmp1 = dest_file.parent_path() / "feodo_tmp.txt";
    auto tmp2 = dest_file.parent_path() / "ipsum_tmp.txt";

    bool ok1 = HttpDownloadToFile(L"https://feodotracker.abuse.ch/downloads/ipblocklist.txt", tmp1);
    bool ok2 = HttpDownloadToFile(L"https://raw.githubusercontent.com/stamparm/ipsum/master/levels/4.txt", tmp2);

    if (!ok1 && !ok2) return false;

    std::ofstream out(dest_file, std::ios::trunc);
    if (!out) return false;

    for (const auto& t : {tmp1, tmp2}) {
        if (std::filesystem::exists(t)) {
            std::ifstream in(t);
            out << in.rdbuf() << "\n";
            in.close();
            std::error_code ec;
            std::filesystem::remove(t, ec);
        }
    }
    return true;
}

std::vector<Finding> NetworkScanner::ScanActiveConnections(std::unordered_set<uint32_t>* out_external_pids) const {
    std::vector<Finding> out;
    DWORD dwSize = 0;
    GetExtendedTcpTable(nullptr, &dwSize, FALSE, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
    if (dwSize == 0) return out;

    std::vector<uint8_t> buf(dwSize);
    if (GetExtendedTcpTable(buf.data(), &dwSize, FALSE, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS, 0) != NO_ERROR) {
        return out;
    }

    auto* table = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(buf.data());
    static const std::map<uint16_t, const char*> ratPortMap = {
        {1604, "DarkComet RAT"},
        {2404, "Remcos RAT"},
        {4782, "QuasarRAT / Pulsar"},
        {5552, "NjRAT"},
        {6606, "AsyncRAT"},
        {7007, "XWorm RAT"},
        {50050, "CobaltStrike C2"}
    };

    DWORD myPid = GetCurrentProcessId();
    std::set<std::string> dedup;

    for (DWORD i = 0; i < table->dwNumEntries; ++i) {
        const auto& row = table->table[i];
        if (row.dwOwningPid == 0 || row.dwOwningPid == 4 || row.dwOwningPid == myPid) continue;
        if (row.dwState != MIB_TCP_STATE_ESTAB && row.dwState != MIB_TCP_STATE_SYN_SENT) continue;

        if (out_external_pids && !IsPrivateOrLoopbackIpv4(row.dwRemoteAddr)) {
            out_external_pids->insert(row.dwOwningPid);
        }

        IN_ADDR remoteAddr{};
        remoteAddr.S_un.S_addr = row.dwRemoteAddr;
        char ipStr[INET_ADDRSTRLEN]{};
        inet_ntop(AF_INET, &remoteAddr, ipStr, sizeof(ipStr));
        std::string remoteIp(ipStr);
        if (remoteIp == "127.0.0.1" || remoteIp == "0.0.0.0") continue;

        uint16_t remotePort = ntohs(static_cast<uint16_t>(row.dwRemotePort));

        std::wstring procPath;
        HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, row.dwOwningPid);
        if (hProc) {
            wchar_t pbuf[MAX_PATH * 2]{};
            DWORD sz = MAX_PATH * 2;
            if (QueryFullProcessImageNameW(hProc, 0, pbuf, &sz)) {
                procPath.assign(pbuf, sz);
            }
            CloseHandle(hProc);
        }

        std::string key = std::to_string(row.dwOwningPid) + ":" + remoteIp + ":" + std::to_string(remotePort);
        if (!dedup.insert(key).second) continue;

        if (bad_ips_.count(remoteIp) > 0) {
            Finding f;
            f.category = Category::NETWORK_C2;
            f.severity = Severity::CRITICAL;
            f.family = "RAT.ActiveC2Connection";
            f.target = (procPath.empty() ? "PID " + std::to_string(row.dwOwningPid) : WideToUtf8(procPath)) +
                       " -> " + remoteIp + ":" + std::to_string(remotePort);
            f.reason = "Активная сессия с известным C2-сервером RAT (" + remoteIp + ")";
            f.pid = row.dwOwningPid;
            if (!procPath.empty() && !IsVerifiedSystemBinary(procPath)) f.file_path = procPath;
            out.push_back(std::move(f));
            continue;
        }

        auto portIt = ratPortMap.find(remotePort);
        if (portIt != ratPortMap.end() && !procPath.empty() &&
            (IsUserWritableSuspiciousPath(procPath) || (IsLegitWindowsSystemPath(procPath) && !IsVerifiedSystemBinary(procPath)))) {
            std::wstring lowP = ToLowerW(procPath);
            if (lowP.find(L"c:\\programdata\\") == std::wstring::npos) {
                TrustStatus tr = VerifyFileTrust(procPath);
                if (tr == TrustStatus::UNSIGNED || tr == TrustStatus::INVALID_SIGNATURE) {
                    Finding f;
                    f.category = Category::NETWORK_C2;
                    f.severity = Severity::HIGH;
                    f.family = std::string("RAT.CanonicalPort (") + portIt->second + ")";
                    f.target = WideToUtf8(procPath) + " (PID " + std::to_string(row.dwOwningPid) + ") -> " +
                               remoteIp + ":" + std::to_string(remotePort);
                    f.reason = "Неподписанный процесс держит соединение на порту RAT " +
                               std::to_string(remotePort) + " (" + portIt->second + ")";
                    f.pid = row.dwOwningPid;
                    if (!IsVerifiedSystemBinary(procPath)) f.file_path = procPath;
                    out.push_back(std::move(f));
                }
            }
        }
    }
    return out;
}

std::vector<Finding> NetworkScanner::ScanDnsCache(bool has_suspicious_local_process) const {
    std::vector<Finding> out;
    if (bad_domains_.empty() && !has_suspicious_local_process) {
        return out;
    }

    HMODULE hDns = LoadLibraryW(L"dnsapi.dll");
    if (!hDns) return out;

    struct RawDnsCacheEntry {
        RawDnsCacheEntry* pNext;
        PWSTR pszName;
        unsigned short wType;
        unsigned short wDataLength;
        unsigned long dwFlags;
    };
    using FnGetCache = BOOL(WINAPI*)(RawDnsCacheEntry**);
    using FnDnsFree = void(WINAPI*)(PVOID, int);
    auto pGetCache = reinterpret_cast<FnGetCache>(reinterpret_cast<void*>(GetProcAddress(hDns, "DnsGetCacheDataTable")));
    auto pDnsFree = reinterpret_cast<FnDnsFree>(reinterpret_cast<void*>(GetProcAddress(hDns, "DnsFree")));

    if (!pGetCache) {
        FreeLibrary(hDns);
        return out;
    }

    RawDnsCacheEntry* head = nullptr;
    if (!pGetCache(&head) || !head) {
        FreeLibrary(hDns);
        return out;
    }

    static const std::vector<std::string> riskTunnels = {
        ".duckdns.org", ".linkpc.net", ".ddns.net", ".no-ip.org",
        ".hopto.org", ".serveo.net", ".ngrok-free.app", ".trycloudflare.com",
        ".workers.dev"
    };

    std::set<std::string> seen;
    for (RawDnsCacheEntry* cur = head; cur != nullptr; cur = cur->pNext) {
        if (!cur->pszName) continue;
        std::string dom = WideToUtf8(cur->pszName);
        for (char& ch : dom) ch = static_cast<char>(std::tolower((unsigned char)ch));
        while (!dom.empty() && dom.back() == '.') dom.pop_back();
        if (dom.empty() || !seen.insert(dom).second) continue;

        bool confirmed = (bad_domains_.count(dom) > 0);
        if (!confirmed) {
            for (const auto& bd : bad_domains_) {
                if (dom.size() > bd.size() + 1 &&
                    dom.compare(dom.size() - bd.size(), bd.size(), bd) == 0 &&
                    dom[dom.size() - bd.size() - 1] == '.') {
                    confirmed = true;
                    break;
                }
            }
        }
        if (confirmed) {
            Finding f;
            f.category = Category::NETWORK_C2;
            f.severity = Severity::HIGH;
            f.family = "RAT.DnsCache.ConfirmedC2";
            f.target = "DNS Cache: " + dom;
            f.reason = "В системном кэше DNS зафиксировано обращение к известному C2-домену (" + dom + ")";
            out.push_back(std::move(f));
            continue;
        }

        if (has_suspicious_local_process) {
            for (const auto& suf : riskTunnels) {
                if (dom.size() > suf.size() &&
                    dom.compare(dom.size() - suf.size(), suf.size(), suf) == 0) {
                    Finding f;
                    f.category = Category::NETWORK_C2;
                    f.severity = Severity::LOW;
                    f.family = "RAT.DnsCache.SuspiciousTunnel";
                    f.target = "DNS Cache: " + dom;
                    f.reason = "На фоне подозрительного локального процесса в DNS-кэше найден DDNS/туннельный домен (" + dom + ")";
                    out.push_back(std::move(f));
                    break;
                }
            }
        }
    }

    if (pDnsFree) pDnsFree(head, 1);
    FreeLibrary(hDns);
    return out;
}

}
