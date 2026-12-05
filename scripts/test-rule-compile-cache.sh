#!/usr/bin/env bash

set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cc="${CC:-cc}"
build_dir="$(mktemp -d "${TMPDIR:-/tmp}/suricata-rule-cache-test.XXXXXX")"
trap 'rm -rf "${build_dir}"' EXIT

"${cc}" -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror -pthread \
    -I"${root_dir}/src" \
    "${root_dir}/benches/rule_compile_cache_bench.c" \
    "${root_dir}/src/rule-compile-cache.c" \
    -o "${build_dir}/rule-compile-cache-bench"

"${build_dir}/rule-compile-cache-bench"
