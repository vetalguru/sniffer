#!/usr/bin/env bash
# Checks that sniffer and tcpdump choose the same packets for the same filters.
#
# Usage: compare_filters.sh <sniffer> <tcpdump> <data directory>
set -euo pipefail
sniffer="$1"
tcpdump="$2"
input="$3/for-tcpdump.pcap"

filters=(
    "" arp ip ip6 tcp udp icmp icmp6 igmp broadcast multicast
    "host 192.0.2.10" "src host 192.0.2.10" "dst host 192.0.2.10" "src 192.0.2.10" "dst 2001:db8:1::20"
    "ip host 192.0.2.1" "arp host 192.0.2.1" "ip6 host fe80::1"
    "net 192.0.2.0/24" "src net 198.51.100.0/24" "net 2001:db8::/32" "dst net 224.0.0.0/4"
    "port 53" "src port 53" "udp port 443" "tcp port 443" "tcp dst port 443" "portrange 4000-50000"
    "ether host 00:00:5e:00:53:01" "ether src 00:00:5e:00:53:ff" "ether dst host 00:00:5e:00:53:01"
    "less 60" "greater 1000"
    "not tcp" "! arp and ! udp" "tcp or udp" "tcp && port 443 || arp"
    "port 53 or 443" "host 192.0.2.1 or 192.0.2.11" "src port 53 or 443 and tcp"
    "arp or tcp and port 443" "arp or (tcp and port 443)" "not (tcp or udp or arp)" "not not ip6"
    "udp or tcp and src host 192.0.2.10" "udp or (tcp and src host 192.0.2.10)"
)

failures=0
for filter in "${filters[@]}"; do
    expected="$("$tcpdump" -r - -w - "$filter" <"$input" 2>/dev/null | "$sniffer" --utc -r -)"
    actual="$("$sniffer" --utc -r "$input" "$filter")"
    if [[ "$expected" != "$actual" ]]; then
        echo "different packets for \"$filter\":"
        diff <(echo "$expected") <(echo "$actual") || true
        failures=$((failures + 1))
    fi
done
echo "${#filters[@]} filters, $failures differ"
[[ "$failures" -eq 0 ]]
