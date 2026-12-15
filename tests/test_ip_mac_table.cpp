#include "tests.hpp"

#include <cassert>
#include "ip_mac_table.hpp"

void test_ip_mac_table() {
    IpMacTable table;
    const uint8_t mac_a[6] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};
    const uint8_t mac_b[6] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
    const uint32_t ip = 0xC0A80101; // 192.168.1.1

    assert(table.check(ip, mac_a) == std::nullopt);       // first sighting: learn silently
    assert(table.check(ip, mac_a) == std::nullopt);       // same ip, same mac: quiet
    assert(table.check(ip, mac_b).has_value());           // same ip, different mac: alert
    assert(table.check(ip, mac_b) == std::nullopt);       // rebound to mac_b: quiet again
    assert(table.check(0x0A000001, mac_a) == std::nullopt); // unrelated ip: independent
}
