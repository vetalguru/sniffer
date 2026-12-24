#!/usr/bin/env bash
# Runs all fuzzers side by side, each for the given time.
#
# Usage: tools/fuzz.sh <build directory> <seconds>
set -euo pipefail
build="$(realpath "$1")"
seconds="$2"
cd "$(dirname "$0")/.."
corpus="$(mktemp -d)"
trap 'rm -rf "$corpus"' EXIT

pids=()
for fuzzer in "$build"/fuzz/fuzz_*; do
    [[ -f "$fuzzer" && -x "$fuzzer" ]] || continue
    name="$(basename "$fuzzer")"
    mkdir "$corpus/$name"
    arguments=()
    if [[ -f "fuzz/${name#fuzz_}.dict" ]]; then
        arguments+=("-dict=fuzz/${name#fuzz_}.dict")
    fi
    "$fuzzer" "${arguments[@]}" -max_total_time="$seconds" -max_len=2048 -timeout=5 -print_final_stats=1 \
        -artifact_prefix="$name-" "$corpus/$name" >"$corpus/$name.log" 2>&1 &
    pids+=("$!:$name")
done

status=0
for entry in "${pids[@]}"; do
    name="${entry#*:}"
    if wait "${entry%%:*}"; then
        echo "$name: ok, $(grep -oP 'number_of_executed_units: \K\d+' "$corpus/$name.log") runs"
    else
        echo "$name: FAILED"
        tail -n 60 "$corpus/$name.log"
        status=1
    fi
done
exit "$status"
