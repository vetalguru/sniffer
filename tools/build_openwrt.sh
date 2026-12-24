#!/usr/bin/env bash
# Builds the OpenWrt package with the official SDK image and puts it into the given directory. There is also "root" in
# it, with the program and the libraries of that OpenWrt, to try the program under qemu-user.
#
# Usage: tools/build_openwrt.sh <SDK tag> <output directory>
# The tag is <target>-<subtarget>-v<version>, for example mvebu-cortexa9-v24.10.6 for a Linksys WRT1200AC.
set -euo pipefail
tag="$1"
mkdir -p "$2"
output="$(realpath "$2")"
root="$(realpath "$(dirname "$0")/..")"

container="$(docker create --volume "$root:/sniffer:ro" --env "JOBS=$(nproc)" "openwrt/sdk:$tag" bash -euc '
    echo "src-link sniffer /sniffer/openwrt" > feeds.conf
    ./scripts/feeds update sniffer
    ./scripts/feeds install sniffer
    make defconfig
    make -j"$JOBS" package/sniffer/compile V=s
    mkdir out
    cp bin/packages/*/sniffer/sniffer*.ipk out/
    mkdir -p out/root/lib
    tar -xzOf out/sniffer*.ipk ./data.tar.gz | tar -xz -C out/root
    cp -P staging_dir/toolchain-*/lib/{ld-musl-*,libc.so,libgcc_s.so*,libstdc++.so*} out/root/lib/
')"
trap 'docker rm --force "$container" >/dev/null' EXIT
docker start --attach "$container"
docker cp "$container:/builder/out/." "$output"
ls -l "$output"
