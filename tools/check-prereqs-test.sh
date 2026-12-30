#!/usr/bin/env bash
# With any required tool absent, a parallel check must fail before Cargo starts. A standalone build is independent.
set -euo pipefail
cd "$(dirname "$0")/.."
make_path=$(command -v make)
bin=$(mktemp -d)
trap 'rm -r -- "$bin"' EXIT
for tool in grep cut tr; do ln -s "$(command -v "$tool")" "$bin/$tool"; done
printf '%s\n' '#!/bin/bash' 'echo "$@" >> "$0.log"' > "$bin/cargo"
chmod +x "$bin/cargo"
for tool in jq python3; do ln -s /bin/true "$bin/$tool"; done
for missing in curl jq python3; do
    if PATH="$bin" "$make_path" -j2 check > "$bin/log" 2>&1; then
        echo "check unexpectedly passed without $missing" >&2
        exit 1
    fi
    grep -q "check: $missing not found" "$bin/log"
    test ! -e "$bin/cargo.log"
    # The next round has this tool and misses the next one.
    if [[ $missing == curl ]]; then mv "$bin/jq" "$bin/curl"; fi
    if [[ $missing == jq ]]; then mv "$bin/python3" "$bin/jq"; fi
done
grep -q "not found.*tests of the tools" "$bin/log"
if grep -q "check-vendor needs it" "$bin/log"; then
    echo "the text names check-vendor for python3" >&2
    exit 1
fi
unlink "$bin/curl"
unlink "$bin/jq"
PATH="$bin" "$make_path" -j2 build
grep -qx 'build --locked' "$bin/cargo.log"
