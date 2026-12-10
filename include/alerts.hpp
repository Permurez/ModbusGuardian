#pragma once
#include <string>
#include "packet_parser.hpp"

// Prints one alert together with the address of the host that sent the packet.
void report_alert(const PacketInfo& info, const std::string& message);
