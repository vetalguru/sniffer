# sniffer

Passive network analyzer for Linux. It only reads traffic: it never sends or changes a packet.

It decodes Ethernet, VLAN, ARP, IPv4, IPv6, TCP, UDP, ICMP, ICMPv6 and DNS, captures live and
reads and writes pcap files. A home network monitor comes next.

```console
$ sudo sniffer -i eth0
22:13:20.000000 ARP who-has 192.0.2.1 tell 192.0.2.10
22:13:20.125000 ARP 192.0.2.1 is-at 00:00:5e:00:53:ff
22:13:20.250000 IP 192.0.2.10.40000 > 192.0.2.1.53: DNS 4660+ A? www.example.com. (33)
22:13:20.375000 IP 192.0.2.1.53 > 192.0.2.10.40000: DNS 4660 A? www.example.com. -> CNAME cdn.example.net., A 198.51.100.20 (108)
22:13:20.500000 IP 192.0.2.10.50000 > 198.51.100.20.443: Flags [S], seq 1000, win 8192, length 0
```

## Capture

```sh
sniffer -D                              # list the interfaces
sudo sniffer -i eth0                    # until Ctrl+C
sudo sniffer -i eth0 -w capture.pcap    # to a file for later, or for Wireshark
sniffer -r capture.pcap
```

Capturing needs root or `CAP_NET_RAW`. The privileges are given up as soon as the capture is open and before the first
packet is parsed: root becomes `nobody` (`-Z` chooses another user), capabilities are dropped. To capture without root:

```sh
sudo setcap cap_net_raw+ep sniffer
```

There is no libpcap underneath: the program uses a Linux packet socket itself. Ethernet, loopback and tunnel interfaces
without a link header (WireGuard, OpenVPN, Tailscale) are supported.

`-` stands for the standard streams, so a capture can come from another machine:

```sh
ssh router tcpdump -i br-lan -U -w - | sniffer -r -
```

## Filters

A filter chooses packets in a subset of the tcpdump language:

```sh
sniffer -r capture.pcap 'udp port 53'
sniffer -r capture.pcap 'host 192.0.2.10 and not (port 80 or 443)'
sniffer -r capture.pcap -w dns.pcap 'port 53'
```

As in tcpdump, `and` and `or` have the same precedence and are taken from left to right. Unlike in tcpdump, a filter sees
through VLAN tags and IPv6 extension headers, and takes numbers only: no host, network or service names. `sniffer --help`
lists the conditions. The tests compare 47 filters with tcpdump.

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
