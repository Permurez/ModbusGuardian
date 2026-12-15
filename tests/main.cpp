#include <iostream>
#include "tests.hpp"

int main() {
    test_mbframe();
    test_detection_rules();
    test_ip_mac_table();
    test_request_rate_limiter();
    std::cout << "All tests passed\n";
    return 0;
}
