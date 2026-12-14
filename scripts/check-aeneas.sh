#!/usr/bin/env bash
# Copyright 2026 The NATS Authors
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Checks that the codec core, src/codec.rs, stays in the subset of Rust that Charon and Aeneas
# translate to Lean.
#
# It runs Charon on fv/, which compiles src/codec.rs on its own under #![no_std], then Aeneas
# with its Lean backend, and fails on:
#   - any Charon or Aeneas error,
#   - `sorry` or `axiom` anywhere in the generated Lean (scanned, not built),
#   - a `pub fn` of src/codec.rs with no Lean definition.
#
# Usage:
#   CHARON=/path/to/charon AENEAS=/path/to/aeneas scripts/check-aeneas.sh [OUT_DIR]
#
# CHARON and AENEAS default to `charon` and `aeneas` on PATH. Use the charon that ships with the
# Aeneas release: Aeneas reads only the LLBC version its own Charon writes. Charon needs the Rust
# nightly named in the rust-toolchain file of that release, with the rustc-dev, llvm-tools and
# rust-src components. OUT_DIR defaults to target/aeneas.

set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
out=${1:-"$root/target/aeneas"}
charon=${CHARON:-charon}
aeneas=${AENEAS:-aeneas}

mkdir -p "$out"
rm -rf "$out/lean"
llbc="$out/nats_nkeys_core.llbc"

fail() {
    echo "check-aeneas: FAIL: $*" >&2
    exit 1
}

# Strips terminal escapes and carriage returns from the progress bars both tools draw.
clean() {
    sed -e 's/\x1b\[[0-9;?]*[a-zA-Z]//g' | tr '\r' '\n'
}

echo "check-aeneas: $("$charon" version 2>&1 | head -n 1) (charon), $("$aeneas" -version 2>&1 | head -n 1)"

if ! (cd "$root/fv" && CARGO_TARGET_DIR="$out/target" "$charon" cargo --preset=aeneas \
    --dest-file "$llbc") >"$out/charon.log" 2>&1; then
    clean <"$out/charon.log" >&2
    fail "Charon failed"
fi
if clean <"$out/charon.log" | grep -E '^(error|\[Error\])' >/dev/null; then
    clean <"$out/charon.log" >&2
    fail "Charon reported an error"
fi

if ! "$aeneas" -backend lean -split-files -abort-on-error -dest "$out/lean" "$llbc" \
    >"$out/aeneas.log" 2>&1; then
    clean <"$out/aeneas.log" >&2
    fail "Aeneas failed"
fi
if clean <"$out/aeneas.log" | grep -E '\[Error\]|\[Warning\]' >/dev/null; then
    clean <"$out/aeneas.log" | grep -E '\[Error\]|\[Warning\]' >&2
    fail "Aeneas reported an error or a warning"
fi

shopt -s nullglob
lean_files=("$out"/lean/*.lean)
[ ${#lean_files[@]} -gt 0 ] || fail "Aeneas generated no Lean"

if grep -nwE 'sorry|axiom' "${lean_files[@]}"; then
    fail "the generated Lean contains sorry or axiom"
fi

# Every public function of the core must have a Lean definition of its own, so a function that
# Aeneas skipped is caught too.
missing=0
for f in $(grep -oE '^pub fn [a-z0-9_]+' "$root/src/codec.rs" | awk '{print $3}'); do
    if ! grep -qE "^def codec\.$f( |$)" "${lean_files[@]}"; then
        echo "check-aeneas: no Lean definition for codec::$f" >&2
        missing=1
    fi
done
[ "$missing" -eq 0 ] || fail "functions missing from the generated Lean"

echo "check-aeneas: OK: $(basename -a "${lean_files[@]}" | tr '\n' ' ')in $out/lean," \
    "$(grep -cE '^def ' "${lean_files[@]}" | awk -F: '{s+=$2} END {print s}') definitions," \
    "no sorry, no axiom"
