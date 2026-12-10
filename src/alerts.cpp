#include "alerts.hpp"
#include <iostream>

// Formats an IPv4 address stored in host byte order as dotted decimal.
static std::string format_ipv4(uint32_t ip) {
    return std::to_string(ip >> 24) + "." + std::to_string((ip >> 16) & 0xFF) + "."
         + std::to_string((ip >> 8) & 0xFF) + "." + std::to_string(ip & 0xFF);
}

void report_alert(const PacketInfo& info, const std::string& message) {
    std::cout << "ALERT: " << message << " | Source: " << format_ipv4(info.src_ip) << std::endl;
}
