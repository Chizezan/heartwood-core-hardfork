#!/usr/bin/env bash
# check-licences-test.sh: tests of tools/check-licences.sh on small trees made here.
#
#   tools/check-licences-test.sh
#
# A good tree passes. An Apache-2.0 crate that depends on an AGPL-3.0-only crate (as a normal, a
# dev or a target-specific dependency, under its own name or under another one given in the crate or
# in its workspace's table), a crate whose licence differs from REUSE.toml, an Apache-2.0
# crate without its own LICENSE, and a crate with a licence of neither kind each fail, and so do two
# crates of one name and a tree without a crate. Runs no cargo
# command and needs no network.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd -P)
check="$here/tools/check-licences.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail=0

make_tree() { # DIR: a good tree with one AGPL crate (node) and one Apache crate (lib)
    local d=$1
    mkdir -p "$d/packages/lib" "$d/packages/node"
    cat >"$d/Cargo.toml" <<'EOF'
[workspace]
members = ["packages/lib", "packages/node"]
[workspace.package]
license = "AGPL-3.0-only"
EOF
    cat >"$d/packages/lib/Cargo.toml" <<'EOF'
[package]
name = "lib"
license = "Apache-2.0"
EOF
    cat >"$d/packages/node/Cargo.toml" <<'EOF'
[package]
name = "node"
license.workspace = true
[dependencies]
lib = { path = "../lib" }
EOF
    printf 'Apache License\nVersion 2.0, January 2004\n' >"$d/packages/lib/LICENSE"
    cat >"$d/REUSE.toml" <<'EOF'
version = 1
[[annotations]]
path = ["**", "*"]
precedence = "closest"
SPDX-FileCopyrightText = "2026 Mono Labs R&D LLC"
SPDX-License-Identifier = "AGPL-3.0-only"
[[annotations]]
path = "packages/lib/**"
precedence = "override"
SPDX-FileCopyrightText = "2026 Mono Labs R&D LLC"
SPDX-License-Identifier = "Apache-2.0"
EOF
}

expect() { # NAME WANT(0|1) DIR
    local out rc=0
    out=$("$check" "$3" 2>&1) || rc=$?
    if { [ "$2" = 0 ] && [ "$rc" = 0 ]; } || { [ "$2" = 1 ] && [ "$rc" != 0 ]; }; then
        echo "check-licences-test: ok: $1"
    else
        echo "check-licences-test: FAILED: $1 (exit $rc)" >&2
        echo "$out" >&2
        fail=1
    fi
}

make_tree "$work/good"
expect "a good tree passes" 0 "$work/good"

make_tree "$work/dep"
printf '[dependencies]\nnode = { path = "../node" }\n' >>"$work/dep/packages/lib/Cargo.toml"
expect "an Apache crate with an AGPL dependency fails" 1 "$work/dep"

make_tree "$work/dev"
printf '[dev-dependencies]\nnode = { path = "../node" }\n' >>"$work/dev/packages/lib/Cargo.toml"
expect "an Apache crate with an AGPL dev-dependency fails" 1 "$work/dev"

make_tree "$work/target"
printf '[target.\x27cfg(unix)\x27.dev-dependencies]\nnode = { path = "../node" }\n' >>"$work/target/packages/lib/Cargo.toml"
expect "an Apache crate with a target-specific AGPL dev-dependency fails" 1 "$work/target"

make_tree "$work/renamed"
printf '[dependencies]\nother = { package = "node", path = "../node" }\n' >>"$work/renamed/packages/lib/Cargo.toml"
expect "an Apache crate with a renamed AGPL dependency fails" 1 "$work/renamed"

make_tree "$work/shared"
printf '[workspace.dependencies]\nother = { package = "node", path = "packages/node" }\n' >>"$work/shared/Cargo.toml"
printf '[dev-dependencies]\nother = { workspace = true }\n' >>"$work/shared/packages/lib/Cargo.toml"
expect "an Apache crate with an AGPL dependency renamed in the workspace's table fails" 1 "$work/shared"

make_tree "$work/own"
mkdir -p "$work/own/packages/lib/fuzz"
printf '[package]\nname = "lib-fuzz"\nlicense = "Apache-2.0"\n[workspace]\n' >"$work/own/packages/lib/fuzz/Cargo.toml"
printf 'Apache License\nVersion 2.0, January 2004\n' >"$work/own/packages/lib/fuzz/LICENSE"
expect "an Apache crate that is a workspace of its own passes" 0 "$work/own"
printf '[workspace.dependencies]\nother = { package = "node", path = "../../node" }\n[dependencies]\nother.workspace = true\n' >>"$work/own/packages/lib/fuzz/Cargo.toml"
expect "an AGPL dependency renamed in the table of a workspace of its own fails" 1 "$work/own"

make_tree "$work/shared-apache"
printf '[workspace.dependencies]\nother = { package = "lib", path = "packages/lib" }\nnode = "1"\n' >>"$work/shared-apache/Cargo.toml"
mkdir -p "$work/shared-apache/packages/lib/more"
printf '[package]\nname = "more"\nlicense = "Apache-2.0"\n[dependencies]\nother = { workspace = true }\n' >"$work/shared-apache/packages/lib/more/Cargo.toml"
printf 'Apache License\nVersion 2.0, January 2004\n' >"$work/shared-apache/packages/lib/more/LICENSE"
expect "an Apache crate with an Apache dependency renamed in the workspace's table passes" 0 "$work/shared-apache"

make_tree "$work/unknown"
printf '[dependencies]\nother = { workspace = true }\n' >>"$work/unknown/packages/lib/Cargo.toml"
expect "a dependency that the workspace's table does not hold fails" 1 "$work/unknown"

make_tree "$work/twice"
mkdir -p "$work/twice/tools/node"
printf '[package]\nname = "node"\nlicense.workspace = true\n' >"$work/twice/tools/node/Cargo.toml"
expect "two crates of one name fail" 1 "$work/twice"

mkdir -p "$work/empty"
make_tree "$work/empty/source"
cp "$work/empty/source/Cargo.toml" "$work/empty/source/REUSE.toml" "$work/empty/"
mv "$work/empty/source" "$work/moved"
expect "a tree without a crate fails" 1 "$work/empty"

make_tree "$work/mismatch"
sed -i.bak 's/license = "Apache-2.0"/license = "AGPL-3.0-only"/' "$work/mismatch/packages/lib/Cargo.toml"
expect "a crate that differs from REUSE.toml fails" 1 "$work/mismatch"

make_tree "$work/nofile"
rm "$work/nofile/packages/lib/LICENSE"
expect "an Apache crate without a LICENSE file fails" 1 "$work/nofile"

make_tree "$work/other"
sed -i.bak 's/license = "Apache-2.0"/license = "MIT"/' "$work/other/packages/lib/Cargo.toml"
expect "a crate with another licence fails" 1 "$work/other"

make_tree "$work/none"
sed -i.bak '/^license = /d' "$work/none/packages/lib/Cargo.toml"
expect "a crate with no licence fails" 1 "$work/none"

make_tree "$work/apache-uses-apache"
mkdir -p "$work/apache-uses-apache/packages/base"
printf '[package]\nname = "base"\nlicense = "Apache-2.0"\n' >"$work/apache-uses-apache/packages/base/Cargo.toml"
printf 'Apache License\nVersion 2.0, January 2004\n' >"$work/apache-uses-apache/packages/base/LICENSE"
sed -i.bak 's|"packages/lib/\*\*"|["packages/lib/**", "packages/base/**"]|' "$work/apache-uses-apache/REUSE.toml"
sed -i.bak 's|members = \[|members = ["packages/base", |' "$work/apache-uses-apache/Cargo.toml"
printf '[dependencies]\nbase = { path = "../base" }\n' >>"$work/apache-uses-apache/packages/lib/Cargo.toml"
expect "an Apache crate may depend on an Apache crate" 0 "$work/apache-uses-apache"

[ "$fail" = 0 ] && echo "check-licences-test: every case behaves as written"
exit "$fail"
