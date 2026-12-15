cmake_minimum_required(VERSION 3.20)
project(modbus_guardian C CXX)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Shared frame codec: pure C, no I/O
add_library(mbframe STATIC src/mbframe.c)
target_include_directories(mbframe PUBLIC include)
target_compile_options(mbframe PRIVATE -Wall -Wextra -Wpedantic -g)

# Traffic generator / Modbus TCP client
add_executable(mbgen src/mbgen.c)
target_link_libraries(mbgen PRIVATE mbframe)
target_compile_options(mbgen PRIVATE -Wall -Wextra -Wpedantic -g)

# Passive sniffer / IDS
add_executable(modbus-guardian src/main.cpp src/packet_parser.cpp src/cli_options.cpp
               src/detection_rules.cpp src/alerts.cpp src/ip_mac_table.cpp
               src/request_rate_limiter.cpp)
target_link_libraries(modbus-guardian PRIVATE mbframe pcap)
target_compile_options(modbus-guardian PRIVATE -Wall -Wextra -Wpedantic -g)

# Unit tests for the pure, network-free logic: mbframe plus modbus-guardian's
# detection rules. No pcap/root needed, so these run in CI on every push.
enable_testing()
add_executable(unit_tests tests/main.cpp tests/test_mbframe.cpp tests/test_detection_rules.cpp
                tests/test_ip_mac_table.cpp tests/test_request_rate_limiter.cpp
                src/detection_rules.cpp src/ip_mac_table.cpp src/request_rate_limiter.cpp)
target_include_directories(unit_tests PRIVATE tests)
target_link_libraries(unit_tests PRIVATE mbframe)
target_compile_options(unit_tests PRIVATE -Wall -Wextra -Wpedantic -g)
add_test(NAME unit_tests COMMAND unit_tests)