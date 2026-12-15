#include "tests.hpp"

#include <cassert>
#include <string>
#include "mbframe.h"

namespace {

void test_parse_frame_rejects_invalid_length() {
    // Length field 300 is above MB_MAX_LENGTH_FIELD (254).
    const uint8_t bad[6] = {0x00, 0x01, 0x00, 0x00, 0x01, 0x2C};
    MbFrame frame;
    assert(mb_parse_frame(bad, sizeof(bad), &frame) == MB_FRAME_INVALID_LENGTH);
}

void test_parse_frame_reports_incomplete() {
    // Too short to even hold the MBAP header.
    const uint8_t too_short[4] = {0x00, 0x01, 0x00, 0x00};
    MbFrame frame;
    assert(mb_parse_frame(too_short, sizeof(too_short), &frame) == MB_FRAME_INCOMPLETE);
}

void test_read_holding_round_trips() {
    uint8_t buf[MB_MAX_ADU];
    const int n = mb_build_read_holding(buf, sizeof(buf), 1, 1, 0, 2);
    assert(n > 0);

    MbFrame frame;
    assert(mb_parse_frame(buf, (size_t)n, &frame) == n);
    assert(frame.transaction_id == 1);
    assert(frame.protocol_id == 0);
    assert(frame.unit_id == 1);
    assert(frame.function_code == MB_FC_READ_HOLDING_REGS);
    assert(frame.data_len == 4);
    assert(mb_build_read_holding(buf, sizeof(buf), 1, 1, 0, 0) < 0);   // qty too small
    assert(mb_build_read_holding(buf, sizeof(buf), 1, 1, 0, 126) < 0); // qty too large
}

void test_read_coils_round_trips() {
    uint8_t buf[MB_MAX_ADU];
    const int n = mb_build_read_coils(buf, sizeof(buf), 2, 1, 0, 8);
    assert(n > 0);
    MbFrame frame;
    assert(mb_parse_frame(buf, (size_t)n, &frame) == n);
    assert(frame.function_code == MB_FC_READ_COILS);
}

void test_write_single_round_trips() {
    uint8_t buf[MB_MAX_ADU];
    int n = mb_build_write_single_reg(buf, sizeof(buf), 3, 1, 5, 1234);
    assert(n > 0);
    MbFrame frame;
    assert(mb_parse_frame(buf, (size_t)n, &frame) == n);
    assert(frame.function_code == MB_FC_WRITE_SINGLE_REG);

    n = mb_build_write_single_coil(buf, sizeof(buf), 4, 1, 3, 1);
    assert(n > 0);
    assert(mb_parse_frame(buf, (size_t)n, &frame) == n);
    assert(frame.function_code == MB_FC_WRITE_SINGLE_COIL);
    assert(frame.data[2] == 0xFF && frame.data[3] == 0x00); // on -> 0xFF00

    n = mb_build_write_single_coil(buf, sizeof(buf), 4, 1, 3, 0);
    assert(mb_parse_frame(buf, (size_t)n, &frame) == n);
    assert(frame.data[2] == 0x00 && frame.data[3] == 0x00); // off -> 0x0000
}

void test_write_multiple_coils_packs_bits() {
    const uint8_t coils[10] = {1, 0, 1, 1, 0, 0, 0, 0, 1, 1};
    uint8_t buf[MB_MAX_ADU];
    const int n = mb_build_write_multiple_coils(buf, sizeof(buf), 7, 1, 100, 10, coils);
    assert(n > 0);

    MbFrame frame;
    assert(mb_parse_frame(buf, (size_t)n, &frame) == n);
    assert(frame.function_code == MB_FC_WRITE_MULTIPLE_COILS);
    assert(frame.data_len == 2 + 2 + 1 + 2); // addr + qty + byte_count + 2 packed bytes
    assert(frame.data[4] == 0x02);           // byte_count = ceil(10/8)
    assert(frame.data[5] == 0x0D);           // bits 0,2,3 set -> 0b00001101
    assert(frame.data[6] == 0x03);           // bits 8,9 set  -> 0b00000011

    assert(mb_build_write_multiple_coils(buf, sizeof(buf), 1, 1, 0, 0, coils) < 0);
    assert(mb_build_write_multiple_coils(buf, sizeof(buf), 1, 1, 0,
                                          MB_MAX_WRITE_MULTIPLE_COILS + 1, coils) < 0);
}

void test_write_multiple_regs_encodes_values() {
    const uint16_t values[3] = {0x1234, 0x0000, 0xFFFF};
    uint8_t buf[MB_MAX_ADU];
    const int n = mb_build_write_multiple_regs(buf, sizeof(buf), 8, 1, 200, 3, values);
    assert(n > 0);

    MbFrame frame;
    assert(mb_parse_frame(buf, (size_t)n, &frame) == n);
    assert(frame.function_code == MB_FC_WRITE_MULTIPLE_REGS);
    assert(frame.data[4] == 6); // byte_count = 3 * 2
    assert(frame.data[5] == 0x12 && frame.data[6] == 0x34);
    assert(frame.data[9] == 0xFF && frame.data[10] == 0xFF);

    assert(mb_build_write_multiple_regs(buf, sizeof(buf), 1, 1, 0,
                                         MB_MAX_WRITE_MULTIPLE_REGS + 1, values) < 0);
}

void test_function_name_and_known() {
    assert(mb_is_known_function(MB_FC_READ_HOLDING_REGS));
    assert(mb_is_known_function(MB_FC_READ_HOLDING_REGS | MB_FC_ERROR_BIT)); // exception, same base code
    assert(!mb_is_known_function(0x2B));                                    // not one of ours
    assert(std::string(mb_function_name(0x2B)) == "Unknown");
    assert(std::string(mb_function_name(MB_FC_WRITE_MULTIPLE_REGS)) == "Write Multiple Registers");
}

} // namespace

void test_mbframe() {
    test_parse_frame_rejects_invalid_length();
    test_parse_frame_reports_incomplete();
    test_read_holding_round_trips();
    test_read_coils_round_trips();
    test_write_single_round_trips();
    test_write_multiple_coils_packs_bits();
    test_write_multiple_regs_encodes_values();
    test_function_name_and_known();
}
