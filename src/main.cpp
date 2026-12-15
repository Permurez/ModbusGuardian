#include <iostream>
#include <string>
#include "cli_options.hpp"
#include <pcap.h>
#include "mbframe.h"
#include "byte_order.h"
#include "packet_parser.hpp"
#include "detection_rules.hpp"
#include "alerts.hpp"
#include "ip_mac_table.hpp"
#include "request_rate_limiter.hpp"

// More than this many requests from one IP within FLOOD_WINDOW_SECONDS looks like a flood.
constexpr int FLOOD_MAX_REQUESTS = 50;
constexpr double FLOOD_WINDOW_SECONDS = 1.0;

// Converts a pcap packet timestamp to seconds, so the flood window works
// the same way on a live interface and on a replayed capture file.
static double timestamp_seconds(const struct timeval& ts) {
    return static_cast<double>(ts.tv_sec) + static_cast<double>(ts.tv_usec) / 1e6;
}


// A request travels from the client to the server port.
static bool is_request(const PacketInfo& info, int server_port) {
    return info.dst_port == server_port;
}
 
// The function code says how the data bytes are laid out. Only these requests put a 2-byte start address first, followed by a 2-byte quantity or value. Error responses (code + 0x80) are not on the list, so they are rejected too.
static bool request_starts_with_address(uint8_t code) {
    switch (code) {
        case MB_FC_READ_COILS:
        case MB_FC_READ_DISCRETE_INPUTS:
        case MB_FC_READ_HOLDING_REGS:
        case MB_FC_READ_INPUT_REGS:
        case MB_FC_WRITE_SINGLE_COIL:
        case MB_FC_WRITE_SINGLE_REG:
        case MB_FC_WRITE_MULTIPLE_COILS:
        case MB_FC_WRITE_MULTIPLE_REGS:
            return true;
        default:
            return false;
    }
}
 
// Checks that the address and quantity can be read safely:
// the frame type has them, and the frame is long enough to hold them.
static bool has_request_fields(const MbFrame& frame) {
    return request_starts_with_address(frame.function_code) && frame.data_len >= 4;
}
 
// Prints the start address (bytes 0-1) and the quantity or written value (bytes 2-3).
static void print_request_fields(const MbFrame& frame) {
    std::cout << " | Address: " << read_u16_be(frame.data)
              << " | Quantity/Value: " << read_u16_be(frame.data + 2);
}
 
// Responses reuse the request's function code, but their data bytes mean
// something else, so the address is printed only for requests.
static void print_frame(const MbFrame& frame, bool is_request_frame) {
    std::cout << "Transaction ID: " << frame.transaction_id
              << " | Unit ID: " << static_cast<int>(frame.unit_id)
              << " | Function: " << static_cast<int>(frame.function_code)
              << " (" << mb_function_name(frame.function_code) << ")"
              << " | Data bytes: " << frame.data_len;
    if (is_request_frame && has_request_fields(frame)) print_request_fields(frame);
    std::cout << std::endl;
}
 
// Runs the detection rules on a request and reports what they find.
static void check_request(const PacketInfo& info, const MbFrame& frame) {
    if (const auto alert = check_write_request(frame)) report_alert(info, *alert);
}

// A single TCP segment can carry several Modbus frames.
static void handle_frames(const PacketInfo& info, bool is_request_frame) {
    size_t offset = 0;
    while (offset < info.payload_len) {
        MbFrame frame;
        const int size = mb_parse_frame(info.payload + offset, info.payload_len - offset, &frame);
        if (size <= 0) {
            if (const auto alert = check_frame_parse_error(size)) report_alert(info, *alert);
            return;
        }
        print_frame(frame, is_request_frame);
        if (const auto alert = check_protocol_id(frame)) report_alert(info, *alert);
        if (const auto alert = check_unknown_function(frame)) report_alert(info, *alert);
        if (is_request_frame) check_request(info, frame);
        offset += static_cast<size_t>(size);
    }
}
 
// Persist across packets for the lifetime of the capture.
static IpMacTable& ip_mac_table() {
    static IpMacTable table;
    return table;
}
static RequestRateLimiter& request_rate_limiter() {
    static RequestRateLimiter limiter(FLOOD_MAX_REQUESTS, FLOOD_WINDOW_SECONDS);
    return limiter;
}

void packetHandler(u_char* user_data, const struct pcap_pkthdr* pkthdr, const u_char* packet) {
    PacketInfo info;
    if (!parse_packet(packet, pkthdr->caplen, info)) return;
    if (const auto alert = ip_mac_table().check(info.src_ip, info.src_mac)) report_alert(info, *alert);
    // user_data points to the server port (int) passed to pcap_loop in capture_packets.
    const int server_port = *reinterpret_cast<const int*>(user_data);
    const bool is_request_packet = is_request(info, server_port);
    if (is_request_packet) {
        const double now = timestamp_seconds(pkthdr->ts);
        if (const auto alert = request_rate_limiter().check(info.src_ip, now)) report_alert(info, *alert);
    }
    handle_frames(info, is_request_packet);
}
 
// Opens a capture source (live interface or pcap file) based on the provided options.
static pcap_t* open_capture(const CliOptions& options, char* errbuf) {
    if (!options.pcap_path.empty()) return pcap_open_offline(options.pcap_path.c_str(), errbuf);
    return pcap_open_live(options.iface.c_str(), 65535, 1, 1000, errbuf);
}
 
static bool is_ethernet(pcap_t* handle) {
    return pcap_datalink(handle) == DLT_EN10MB;
}
// Applies a BPF filter to capture only TCP packets on the specified port.
static bool apply_port_filter(pcap_t* handle, int port) {
    bpf_program program;
    if (pcap_compile(handle, &program, ("tcp port " + std::to_string(port)).c_str(), 1, PCAP_NETMASK_UNKNOWN) == -1) return false;
    const bool applied = pcap_setfilter(handle, &program) == 0;
    pcap_freecode(&program);
    return applied;
}
// Prepares the capture handle by checking the link type and applying the port filter.
static bool prepare_capture(pcap_t* handle, int port) {
    if (!is_ethernet(handle)) return false;
    return apply_port_filter(handle, port);
}
// Runs the capture loop; returns false and prints the reason on failure.
static bool capture_packets(pcap_t* handle, int port) {
    if (!prepare_capture(handle, port)) {
        std::cerr << "Unsupported link type or invalid filter" << std::endl;
        return false;
    }
    // Pass the server port to packetHandler as user_data.
    if (pcap_loop(handle, 0, packetHandler, reinterpret_cast<u_char*>(&port)) != PCAP_ERROR) return true;
    std::cerr << "Capture failed: " << pcap_geterr(handle) << std::endl;
    return false;
}
 
static int run_capture(const CliOptions& options) {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t* handle = open_capture(options, errbuf);
    if (handle == nullptr) { std::cerr << errbuf << std::endl; return 1; }
    const bool succeeded = capture_packets(handle, options.port);
    pcap_close(handle);
    return succeeded ? 0 : 1;
}
 
int main(int argc, char* argv[]) {
    const auto options = parse_cli_options(argc, argv);
    if (options) return run_capture(*options);
    std::cerr << "Usage: modbus-guardian (--iface <name> | --pcap <file>) [--port <1-65535>]" << std::endl;
    return 2;
}