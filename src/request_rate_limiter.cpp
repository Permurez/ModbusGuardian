#include "request_rate_limiter.hpp"
#include <cstdio>

// Formats seconds with one decimal place, e.g. "1.0".
static std::string format_seconds(double seconds) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%.1f", seconds);
    return buf;
}

RequestRateLimiter::RequestRateLimiter(int max_requests, double window_seconds)
    : max_requests_(max_requests), window_seconds_(window_seconds) {}

std::optional<std::string> RequestRateLimiter::check(uint32_t ip, double now_seconds) {
    Window& window = windows_[ip];

    if (now_seconds - window.start >= window_seconds_) {
        window = Window{now_seconds, 1, false};
        return std::nullopt;
    }

    window.count++;
    if (window.count <= max_requests_ || window.alerted) return std::nullopt;

    window.alerted = true;
    return "Possible flood: more than " + std::to_string(max_requests_)
         + " requests within " + format_seconds(window_seconds_) + "s";
}
