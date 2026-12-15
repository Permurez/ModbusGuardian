#pragma once
#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <unordered_map>

// Remembers which MAC address each source IP has been seen using. A source
// IP that suddenly shows up behind a different MAC is reported, since on a
// local network that is what ARP spoofing of that IP looks like.
class IpMacTable {
public:
    // Looks up ip. If unseen, binds it to mac and returns nullopt. If seen
    // with a different mac, rebinds it to the new mac and returns an alert
    // message; if the mac matches, returns nullopt.
    std::optional<std::string> check(uint32_t ip, const uint8_t mac[6]);

private:
    std::unordered_map<uint32_t, std::array<uint8_t, 6>> table_;
};
