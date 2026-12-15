#include "detection_rules.hpp"
#include "byte_order.h"

// Function codes that change the state of the server.
static bool is_write_function(uint8_t code) {
    switch (code) {
        case MB_FC_WRITE_SINGLE_COIL:
        case MB_FC_WRITE_SINGLE_REG:
        case MB_FC_WRITE_MULTIPLE_COILS:
        case MB_FC_WRITE_MULTIPLE_REGS:
            return true;
        default:
            return false;
    }
}

// Every write request starts with a 2-byte address; it is skipped if the frame is too short.
static std::string describe_write(const MbFrame& frame) {
    std::string text = std::string(mb_function_name(frame.function_code))
                     + " request | Transaction ID: " + std::to_string(frame.transaction_id)
                     + " | Unit ID: " + std::to_string(frame.unit_id);
    if (frame.data_len >= 2) text += " | Address: " + std::to_string(read_u16_be(frame.data));
    return text;
}

std::optional<std::string> check_write_request(const MbFrame& frame) {
    if (!is_write_function(frame.function_code)) return std::nullopt;
    return describe_write(frame);
}

std::optional<std::string> check_frame_parse_error(int parse_result) {
    if (parse_result != MB_FRAME_INVALID_LENGTH) return std::nullopt;
    return "Malformed Modbus frame: MBAP length field out of range";
}

std::optional<std::string> check_protocol_id(const MbFrame& frame) {
    if (frame.protocol_id == 0) return std::nullopt;
    return "Malformed Modbus frame: unexpected protocol ID " + std::to_string(frame.protocol_id);
}

std::optional<std::string> check_unknown_function(const MbFrame& frame) {
    if (mb_is_known_function(frame.function_code)) return std::nullopt;
    return "Unrecognized Modbus function code " + std::to_string(static_cast<int>(frame.function_code));
}
