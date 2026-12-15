#include "tests.hpp"

#include <cassert>
#include "request_rate_limiter.hpp"

void test_request_rate_limiter() {
    RequestRateLimiter limiter(5, 1.0); // 5 requests / 1s window
    const uint32_t ip = 0x0A000001;

    for (int i = 0; i < 5; i++) assert(limiter.check(ip, 0.0 + i * 0.01) == std::nullopt);

    assert(limiter.check(ip, 0.06).has_value());     // 6th request crosses the threshold
    assert(limiter.check(ip, 0.07) == std::nullopt); // same window, already alerted once
    assert(limiter.check(ip, 2.0) == std::nullopt);  // past the window: resets

    assert(limiter.check(0x0A000002, 2.0) == std::nullopt); // unrelated ip: independent
}
