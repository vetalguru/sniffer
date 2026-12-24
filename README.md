# sniffer

Passive network analyzer for Linux. It only reads traffic: it never sends or changes a packet.

It decodes Ethernet, VLAN, ARP, IPv4, IPv6, TCP, UDP, ICMP, ICMPv6 and DNS, captures live and
reads and writes pcap files. `sniffer monitor` shows which device of a home network talks to whom, and how much.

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

## Monitor

```console
$ sudo sniffer monitor -i br-lan
0:05:12, 1.2 GB seen, 2 devices

DEVICE                                             SENT   RECEIVED           NOW
laptop (192.0.2.10)                             25.1 MB     1.1 GB   31.4 Mbit/s
  www.example.com TCP 443                       20.4 MB     1.0 GB
  198.51.100.7 UDP 443                           3.9 MB    88.2 MB
  others                                       801.3 kB     4.0 MB
phone (192.0.2.11)                               2.0 MB    61.9 MB             -
  shop.example.com TCP 443                       1.9 MB    61.9 MB
  others                                        88.0 kB    12.1 kB
```

The table is refreshed until Ctrl+C, then the total stays. Without a terminal only the total is printed. It works on files
too: `sniffer monitor -r capture.pcap`.

- **Devices** are the addresses in the networks of the interface, or in `--local` networks. They are told apart by their
  link addresses, so the IPv4 and IPv6 addresses of a device count together. Names come from the lease file of dnsmasq.
- **Peers** get their names from DNS answers that pass by. The monitor itself never asks. A device that uses DNS over
  HTTPS or TLS hides the names, and its peers are shown as addresses.
- Tables have limits, so forged addresses cannot fill the memory.

The monitor sees only what passes the machine it runs on: the whole network's internet traffic on the router, or one
computer's own traffic elsewhere. Two wired devices on the same switch talk past the router. With flow offloading the
router forwards most packets past the bridge, so capture on it shows only a part.

Nothing has to be installed on the router if it has tcpdump:

```sh
ssh router tcpdump -i br-lan -s 1600 -U -w - | sniffer monitor -r - --local 192.168.1.0/24
```

### On an OpenWrt router

On the router itself the monitor sees the traffic of the whole network with the internet, and the names from its DHCP
server. The package is built with the official SDK image, so it needs Docker:

```sh
tools/build_openwrt.sh mvebu-cortexa9-v24.10.6 out
scp -O out/sniffer_*.ipk root@router:/tmp/
ssh root@router 'opkg update && opkg install /tmp/sniffer_*.ipk'
ssh -t root@router sniffer monitor -i br-lan
```

`mvebu-cortexa9` is the target of a Linksys WRT1200AC. `ubus call system board` shows the target and the release of a
router; the tag is `<target>-<subtarget>-v<release>`. Every CI run also has the package for `mvebu-cortexa9` among its
artifacts. The program takes about 120 kB and pulls in `libstdcpp`.

`openwrt/` can be used as a feed too, see the comment in its `Makefile`.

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
