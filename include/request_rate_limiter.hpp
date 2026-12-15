#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <unordered_map>

// Flags a source IP that sends more than max_requests requests within any
// window_seconds window. A flood of requests can be an attacker hammering
// the server (DoS) or scanning it, neither of which a normal poll cycle does.
class RequestRateLimiter {
public:
    RequestRateLimiter(int max_requests, double window_seconds);

    // now_seconds is the packet's capture time, so this works the same way
    // on a live interface and on a replayed pcap file. Alerts at most once
    // per window, so a sustained flood does not spam one alert per packet.
    std::optional<std::string> check(uint32_t ip, double now_seconds);

private:
    struct Window {
        double start = 0.0;
        int count = 0;
        bool alerted = false;
    };

    std::unordered_map<uint32_t, Window> windows_;
    int max_requests_;
    double window_seconds_;
};
