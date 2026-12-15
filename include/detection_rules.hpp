#pragma once
#include <optional>
#include <string>
#include "mbframe.h"

// Each rule returns an alert message, or nothing if the frame looks normal.

// Flags requests that change coils or registers on the server.
std::optional<std::string> check_write_request(const MbFrame& frame);
