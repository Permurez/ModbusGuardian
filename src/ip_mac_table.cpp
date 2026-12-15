#include "ip_mac_table.hpp"
#include <algorithm>
#include <cstdio>

// Formats a 6-byte MAC address as colon-separated hex, e.g. "aa:bb:cc:dd:ee:ff".
static std::string format_mac(const uint8_t mac[6]) {
    char buf[18];
    std::snprintf(buf, sizeof(buf), "%02x:%02x:%02x:%02x:%02x:%02x",
                  mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return buf;
}

std::optional<std::string> IpMacTable::check(uint32_t ip, const uint8_t mac[6]) {
    std::array<uint8_t, 6> seen_mac;
    std::copy(mac, mac + 6, seen_mac.begin());

    const auto it = table_.find(ip);
    if (it == table_.end()) {
        table_.emplace(ip, seen_mac);
        return std::nullopt;
    }
    if (it->second == seen_mac) return std::nullopt;

    std::string message = "Possible ARP spoofing: MAC changed from " + format_mac(it->second.data())
                         + " to " + format_mac(mac);
    it->second = seen_mac;
    return message;
}
