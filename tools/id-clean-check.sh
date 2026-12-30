#!/bin/sh
# id-clean-check.sh <tree-root> [allowlist-file] [crates]: checks that removed classical names
# do not appear in Rust sources and banned classical-signature crates do not appear in Cargo.lock.
# The allowlist holds one file path per line (comments with #) for intentional refusal/wire entries.
# It matches whole files (case-insensitive substring, so compound identifiers count).
# Exit 0 when clean, 1 when not, 2 when a folder, a lockfile or the dependency graph could not be read.
# ring is not looked for in Cargo.lock by name: rustls-webpki's optional `alloc` feature lists `ring?/alloc`,
# so the lock records ring without it being built. The resolved dependency graph is the test (cargo tree -i ring),
# and deny.toml still bans it.
root=${1:-.}; allow=${2:-}; crates=${3:-all}
stop() { echo "id-clean-check: $1" >&2; exit 2; }
cd "$root" || exit 2
names='bip340|legacy_schnorr|legendre|base58|ripemd|from_passphrase|Secp256k1Bip340|secp256k1|k256|session_proof|attestation_session|pubKeyHash|nethash|vendorField|\bwif\b|activeDelegates|delegates\.json|delegateUpdate|bip39|mnemonic|delegate'
if [ "$crates" = all ]; then dirs="packages tools fuzz"; else dirs=$(echo "$crates" | tr ',' '\n' | sed 's#^#packages/#'); fi
for d in $dirs; do
  [ -n "$(find "$d" -type f \( -name '*.rs' -o -name '*.toml' \) 2>/dev/null | head -n 1)" ] || stop "$d holds no Rust source and no manifest, or is not there"
done
tmp=$(mktemp); trap 'rm -f "$tmp" "$tmp.all"' EXIT
grep -rniE --include='*.rs' --include='*.toml' "$names" $dirs > "$tmp.all" || [ $? = 1 ] || stop "a file could not be read"
grep -v '^tools/idref/' "$tmp.all" | grep -vE '^[^:]*/target/' > "$tmp"
bad=0
cut -d: -f1 "$tmp" | sort -u | while read -r f; do
  if [ -n "$allow" ] && grep -qxF "$f" "$allow"; then continue; fi
  # an entry ending in a slash allows every file under that directory (the attack tool, excluded until its port)
  if [ -n "$allow" ] && awk -v f="$f" '/^#/ || !/\/$/ {next} index(f, $0) == 1 {found=1} END {exit !found}' "$allow"; then continue; fi
  echo "id-clean-check: $f names a removed word ($(grep -c "^$f:" "$tmp") lines)"
done > "$tmp.out"
if [ -s "$tmp.out" ]; then cat "$tmp.out"; rm -f "$tmp.out"; exit 1; fi
rm -f "$tmp.out"
# Every lockfile but those in vendor/, which came with the published crates and which no build reads; each workspace
# has one, tools/ included.
outside_vendor() { find . \( -path ./vendor -o -name target -o -name .git -o -name node_modules \) -prune -o -name "$1" -print; }
manifests=$(outside_vendor Cargo.toml) && locks=$(outside_vendor Cargo.lock) || stop "a folder could not be read"
for m in ./Cargo.toml ./fuzz/Cargo.toml $(grep -lE '^[[:space:]]*\[workspace' $manifests); do
  [ -f "${m%.toml}.lock" ] || stop "${m%.toml}.lock is missing"
done
grep -E '^name = "(secp256k1|secp256k1-sys|k256|ecdsa|rsa|ed25519|ed25519-dalek|curve25519-dalek|p256|p384|p521|bs58|ripemd|bip39)"$' $locks
case $? in
  0) echo "id-clean-check: a banned classical-signature crate is in a Cargo.lock"; exit 1 ;;
  1) ;;
  *) stop "a lockfile could not be read" ;;
esac
# Absent is what cargo itself says: a tree with nothing in it, or no package of that name. Any other error is no answer.
has_ring() {
  if cargo tree --offline "$@" --all-features --target all -e normal,build,dev -i ring > "$tmp" 2> "$tmp.all"; then
    [ -s "$tmp" ]
  elif grep -qF 'package ID specification `ring` did not match any packages' "$tmp.all"; then
    return 1
  else
    cat "$tmp.all" >&2; stop "cargo tree could not read the dependency graph ($*)"
  fi
}
if [ "$crates" = all ]; then
  if has_ring --workspace; then echo "id-clean-check: ring is in the resolved dependency graph"; exit 1; fi
  if has_ring --manifest-path fuzz/Cargo.toml; then echo "id-clean-check: ring is in the resolved dependency graph of fuzz/"; exit 1; fi
fi
echo "id-clean-check: no removed name outside the allowlist; no banned crate in a Cargo.lock"
[ "$crates" = all ] && echo "id-clean-check: ring is not in the resolved dependency graph"
exit 0
