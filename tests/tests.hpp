#pragma once

// Each function exercises one module and aborts (via assert) on the first
// failure. main() runs them all and reports success only if none aborted.
void test_mbframe();
void test_detection_rules();
void test_ip_mac_table();
void test_request_rate_limiter();
