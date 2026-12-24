# sniffer

Passive network analyzer for Linux. It only reads traffic: it never sends or changes a packet.

The 2014 prototype is being rewritten. Decoding is done: Ethernet, VLAN, ARP, IPv4, IPv6, TCP, UDP, ICMP, ICMPv6 and
DNS. Reading captures, filters, live capture and a home network monitor come next.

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
| Linters: clang-format, clang-tidy, cppcheck, shellcheck, yamllint | `tools/lint.sh <build directory>` |
| AddressSanitizer and UndefinedBehaviorSanitizer | `-DSNIFFER_SANITIZE=ON` |
| Fuzzing with libFuzzer | `-DSNIFFER_BUILD_FUZZERS=ON`, then `tools/fuzz.sh <build directory> <seconds>` |
| Coverage | `-DSNIFFER_COVERAGE=ON`, then gcovr |

CI runs all of them, and also the tests on big-endian and 32-bit machines.
