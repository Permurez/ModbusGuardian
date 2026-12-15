#include "tests.hpp"

#include <cassert>
#include "detection_rules.hpp"

namespace {

MbFrame make_frame(uint8_t function_code, uint16_t protocol_id = 0, size_t data_len = 4) {
    static uint8_t data[4] = {0x00, 0x00, 0x00, 0x00};
    MbFrame frame{};
    frame.protocol_id = protocol_id;
    frame.function_code = function_code;
    frame.data = data;
    frame.data_len = data_len;
    return frame;
}

void test_check_write_request() {
    assert(check_write_request(make_frame(MB_FC_READ_HOLDING_REGS)) == std::nullopt);
    assert(check_write_request(make_frame(MB_FC_WRITE_SINGLE_COIL)).has_value());
    assert(check_write_request(make_frame(MB_FC_WRITE_MULTIPLE_REGS)).has_value());
}

void test_check_frame_parse_error() {
    assert(check_frame_parse_error(MB_FRAME_INCOMPLETE) == std::nullopt);
    assert(check_frame_parse_error(MB_FRAME_INVALID_LENGTH).has_value());
    assert(check_frame_parse_error(12) == std::nullopt); // a normal, successful parse size
}

void test_check_protocol_id() {
    assert(check_protocol_id(make_frame(MB_FC_READ_COILS, 0)) == std::nullopt);
    assert(check_protocol_id(make_frame(MB_FC_READ_COILS, 1)).has_value());
}

void test_check_unknown_function() {
    assert(check_unknown_function(make_frame(static_cast<uint8_t>(MB_FC_READ_HOLDING_REGS | MB_FC_ERROR_BIT)))
           == std::nullopt); // legitimate exception response
    assert(check_unknown_function(make_frame(0x2B)).has_value());
}

} // namespace

void test_detection_rules() {
    test_check_write_request();
    test_check_frame_parse_error();
    test_check_protocol_id();
    test_check_unknown_function();
}
