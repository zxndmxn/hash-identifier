#!/usr/bin/env bash
# Crack every sample in testdata/samples.tsv with the hashcat mode this tool
# claims for it. A sample that cracks proves the mode number for that hash.
# Skipped: argon2 (mode 34000 needs hashcat 7.x) and the full LM sample
# (hashcat takes LM as two 16-hex halves; the empty-password hash has no
# password to crack).
set -u
cd "$(dirname "$0")/.."
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
fail=0
while IFS=$'\t' read -r name mode pass hash; do
  [[ "$name" == \#* || -z "$name" ]] && continue
  if [[ "$name" == argon2 || "$name" == "LM (full, two halves)" ]]; then
    printf 'SKIP %-30s -m %s\n' "$name" "$mode"; continue
  fi
  hash=${hash#\*}   # hashcat 6.2.6 wants MySQL5 hashes without the leading *
  printf '%s\n' "$pass" > "$tmp/wl"; printf '%s\n' "$hash" > "$tmp/h"
  out=$(hashcat -m "$mode" -a 0 "$tmp/h" "$tmp/wl" --potfile-disable --force --quiet </dev/null 2>&1)
  if [[ "$out" == *":$pass" ]]; then printf 'OK   %-30s -m %s\n' "$name" "$mode"
  else printf 'FAIL %-30s -m %s\n%s\n' "$name" "$mode" "$out"; fail=1; fi
done < testdata/samples.tsv
exit $fail
