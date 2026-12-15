#pragma once
#include <optional>
#include <string>
#include "mbframe.h"

// Each rule returns an alert message, or nothing if the frame looks normal.

// Flags requests that change coils or registers on the server.
std::optional<std::string> check_write_request(const MbFrame& frame);

// Flags a frame that mb_parse_frame rejected because its MBAP length field
// is outside the allowed range. Does not flag MB_FRAME_INCOMPLETE, since
// that just means the frame is split across TCP segments.
std::optional<std::string> check_frame_parse_error(int parse_result);

// Flags a frame whose MBAP protocol ID is not 0 (Modbus TCP always uses 0).
std::optional<std::string> check_protocol_id(const MbFrame& frame);

// Flags a frame whose function code (exception bit aside) is not one of the
// function codes this project recognizes; may indicate protocol fuzzing.
std::optional<std::string> check_unknown_function(const MbFrame& frame);
