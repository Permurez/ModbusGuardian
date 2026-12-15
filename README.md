# ModbusGuardian

[![CI](https://github.com/Permurez/ModbusGuardian/actions/workflows/ci.yml/badge.svg)](https://github.com/Permurez/ModbusGuardian/actions/workflows/ci.yml)

A lightweight intrusion detection system for Modbus TCP traffic.

## Targets

- **modbus-guardian** (`src/main.cpp`, `src/packet_parser.cpp`, `src/cli_options.cpp`,
  `src/detection_rules.cpp`, `src/alerts.cpp`, `src/ip_mac_table.cpp`) — passive Modbus
  TCP sniffer built on libpcap. Locates the Modbus data by reading the IP and TCP header
  lengths, and checks every read against the captured length. It reads a live interface
  or a capture file, prints every decoded frame and runs the detection rules on every
  packet and request.
- **mbgen** (`src/mbgen.c`) — Modbus TCP test client. Builds requests with the `mbframe`
  library (FC01, FC03, FC05, FC06, FC15, FC16), sends them to a server, and prints the
  responses as hex.
- **mbframe** (`src/mbframe.c`, `include/mbframe.h`) — shared, I/O-free static library
  for building and parsing Modbus TCP frames.

## Building

Requires CMake 3.20+, a C/C++ compiler and libpcap (`libpcap-dev` on Debian/Ubuntu).

```sh
cmake -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build
```

## Running

```sh
# From a capture file
./build/modbus-guardian --pcap docs/modbus-baseline.pcapng --port 5020

# From a live interface
sudo ./build/modbus-guardian --iface lo --port 5020
```

Choose exactly one of `--pcap` and `--iface`. The default port is 502.

## Testing

`tests/` holds a self-contained CTest binary covering `mbframe`
(encoding/decoding, bounds checks) and the detection rules (`detection_rules`,
`ip_mac_table`, `request_rate_limiter`) directly, with no network or root
access needed. It runs on every push and pull request via the GitHub Actions
workflow in `.github/workflows/ci.yml`.

```sh
cmake --build build --target unit_tests
ctest --test-dir build --output-on-failure
```

## Detection rules

Each finding is printed as a line starting with `ALERT:` and ending with the source
address of the packet.

- **Write request** — runs on requests, that is frames sent to the server port. Flags
  any request that changes coils or registers (FC05, FC06, FC15, FC16). Reading is
  harmless, writing changes the process.
- **Malformed frame** — runs on every captured frame, in either direction. Flags a
  frame whose MBAP length field is outside the valid range, which stops decoding and
  may indicate a crafted or corrupted packet rather than ordinary TCP segmentation.
  Also flags a frame whose MBAP protocol ID is not 0, the value Modbus TCP always uses,
  and a frame whose function code (exception bit aside) is not one this project
  recognizes, which may indicate protocol fuzzing or a scanner.
- **ARP spoofing** — runs on every captured packet. Remembers which MAC address each
  source IP was first seen using; a later packet from the same IP but a different MAC
  is flagged, since that is what ARP spoofing of that IP looks like on a local segment.
  A whitelist of expected master IPs is not enough on its own, since an attacker on the
  same segment can spoof the source IP of a legitimate master.
- **Request flood** — runs on requests. Flags a source IP that sends more than 50
  requests within any 1-second window (using the packet's capture time, so it behaves
  the same on a live interface and on a replayed capture file), which looks like a
  denial-of-service attempt or a scan rather than a normal poll cycle. Alerts once per
  window so a sustained flood does not spam one alert per packet.

## Test server

`tools/mbserver.py` runs a pymodbus-based Modbus TCP test server on
`127.0.0.1:5020` with 100 holding registers (`register[i] == i * 10`) and
100 coils, for exercising `mbgen` against a real Modbus endpoint:

```sh
python tools/mbserver.py
```