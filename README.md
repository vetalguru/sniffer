# sniffer

Passive network analyzer for Linux. It only reads traffic: it never sends or changes a packet.

It decodes Ethernet, VLAN, ARP, IPv4, IPv6, TCP, UDP, ICMP, ICMPv6 and DNS, and reads and writes pcap files. Filters,
live capture and a home network monitor come next.

```console
$ sniffer -r capture.pcap
22:13:20.000000 ARP who-has 192.0.2.1 tell 192.0.2.10
22:13:20.125000 ARP 192.0.2.1 is-at 00:00:5e:00:53:ff
22:13:20.250000 IP 192.0.2.10.40000 > 192.0.2.1.53: DNS 4660+ A? www.example.com. (33)
22:13:20.375000 IP 192.0.2.1.53 > 192.0.2.10.40000: DNS 4660 A? www.example.com. -> CNAME cdn.example.net., A 198.51.100.20 (108)
22:13:20.500000 IP 192.0.2.10.50000 > 198.51.100.20.443: Flags [S], seq 1000, win 8192, length 0
```

## Build

Needs CMake 3.22 and a C++20 compiler (GCC 13 or Clang 18). The tests need GoogleTest.

```sh
sudo apt install cmake g++ libgtest-dev
cmake -S . -B build
cmake --build build -j
ctest --test-dir build
```

## Checks

| What | How |
| --- | --- |
| Linters: clang-format, clang-tidy, cppcheck, shellcheck, yamllint, ruff | `tools/lint.sh <build directory>`, `ruff check` |
| AddressSanitizer and UndefinedBehaviorSanitizer | `-DSNIFFER_SANITIZE=ON` |
| Fuzzing with libFuzzer | `-DSNIFFER_BUILD_FUZZERS=ON`, then `tools/fuzz.sh <build directory> <seconds>` |
| Coverage | `-DSNIFFER_COVERAGE=ON`, then gcovr |

CI runs all of them, and also the tests on big-endian and 32-bit machines.
