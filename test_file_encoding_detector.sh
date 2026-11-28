#!/usr/bin/env bash
# Tests for file_encoding_detector.sh. Run with: bash test_file_encoding_detector.sh
#
# The tests source the library and call its functions directly. Fixtures are
# created in a temporary directory so the repository stays clean.

set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=file_encoding_detector.sh
source "${SCRIPT_DIR}/file_encoding_detector.sh"

TMPDIR=$(mktemp -d)
trap 'rm -rf "$TMPDIR"' EXIT

PASS=0
FAIL=0

assert_eq() {
  local expected="$1"
  local actual="$2"
  local label="$3"
  if [[ "$expected" == "$actual" ]]; then
    printf 'ok - %s\n' "$label"
    PASS=$((PASS + 1))
  else
    printf 'not ok - %s\n' "$label"
    printf '  expected: %q\n' "$expected"
    printf '  actual:   %q\n' "$actual"
    FAIL=$((FAIL + 1))
  fi
}

# Write raw bytes given as decimal arguments to a file.
write_bytes() {
  local path="$1"
  shift
  local b
  : > "$path"
  for b in "$@"; do
    printf '\\%03o' "$b" >> "$path"
  done
  # printf does not interpret the escapes it writes; use printf '%b' to emit.
  local escaped
  escaped=$(cat "$path")
  printf '%b' "$escaped" > "$path"
}

# --- BOM cases -------------------------------------------------------------

write_bytes "$TMPDIR/utf8_bom.txt" 239 187 191 104 105
assert_eq "utf-8" "$(detect_file_encoding "$TMPDIR/utf8_bom.txt")" "utf-8 BOM"

write_bytes "$TMPDIR/utf16le_bom.txt" 255 254 104 0 105 0
assert_eq "utf-16le" "$(detect_file_encoding "$TMPDIR/utf16le_bom.txt")" "utf-16le BOM"

write_bytes "$TMPDIR/utf16be_bom.txt" 254 255 0 104 0 105
assert_eq "utf-16be" "$(detect_file_encoding "$TMPDIR/utf16be_bom.txt")" "utf-16be BOM"

# --- ASCII ----------------------------------------------------------------

printf 'hello world\n' > "$TMPDIR/ascii.txt"
assert_eq "ascii" "$(detect_file_encoding "$TMPDIR/ascii.txt")" "plain ascii"

: > "$TMPDIR/empty.txt"
assert_eq "ascii" "$(detect_file_encoding "$TMPDIR/empty.txt")" "empty file is ascii"

# --- UTF-8 without BOM ----------------------------------------------------

# U+00E9 (e acute) is C3 A9 in UTF-8.
write_bytes "$TMPDIR/utf8_latin.txt" 99 97 102 195 169
assert_eq "utf-8" "$(detect_file_encoding "$TMPDIR/utf8_latin.txt")" "utf-8 multibyte no BOM"

# U+20AC (euro) is E2 82 AC.
write_bytes "$TMPDIR/utf8_euro.txt" 226 130 172
assert_eq "utf-8" "$(detect_file_encoding "$TMPDIR/utf8_euro.txt")" "utf-8 3-byte sequence"

# U+1F600 (emoji) is F0 9F 98 80.
write_bytes "$TMPDIR/utf8_emoji.txt" 240 159 152 128
assert_eq "utf-8" "$(detect_file_encoding "$TMPDIR/utf8_emoji.txt")" "utf-8 4-byte sequence"

# --- ISO-8859-1 -----------------------------------------------------------

# 0xE9 is e acute in ISO-8859-1 but is a lone continuation byte in UTF-8.
write_bytes "$TMPDIR/latin1.txt" 99 97 102 233
assert_eq "iso-8859-1" "$(detect_file_encoding "$TMPDIR/latin1.txt")" "latin-1 high byte"

# 0xFF is never a valid UTF-8 lead or continuation byte.
write_bytes "$TMPDIR/latin1_ff.txt" 255 255 255
assert_eq "iso-8859-1" "$(detect_file_encoding "$TMPDIR/latin1_ff.txt")" "latin-1 0xff"

# --- Invalid UTF-8 forms --------------------------------------------------

# Overlong 2-byte encoding of '/' (C0 AF) must not be accepted as UTF-8.
write_bytes "$TMPDIR/overlong2.txt" 192 175
assert_eq "iso-8859-1" "$(detect_file_encoding "$TMPDIR/overlong2.txt")" "overlong 2-byte rejected"

# Overlong 3-byte encoding (E0 80 AF).
write_bytes "$TMPDIR/overlong3.txt" 224 128 175
assert_eq "iso-8859-1" "$(detect_file_encoding "$TMPDIR/overlong3.txt")" "overlong 3-byte rejected"

# UTF-16 surrogate encoded as UTF-8 (ED A0 80) is invalid.
write_bytes "$TMPDIR/surrogate.txt" 237 160 128
assert_eq "iso-8859-1" "$(detect_file_encoding "$TMPDIR/surrogate.txt")" "utf-8 surrogate rejected"

# --- Mixed content --------------------------------------------------------

# Valid UTF-8 followed by a lone continuation byte: must fall back to latin-1.
write_bytes "$TMPDIR/mixed.txt" 195 169 233
assert_eq "iso-8859-1" "$(detect_file_encoding "$TMPDIR/mixed.txt")" "valid utf-8 plus invalid byte"

# --- Verbose variant ------------------------------------------------------

printf 'plain\n' > "$TMPDIR/verbose_ascii.txt"
assert_eq "ascii	all bytes < 0x80" "$(detect_file_encoding_verbose "$TMPDIR/verbose_ascii.txt")" "verbose ascii"

write_bytes "$TMPDIR/verbose_bom.txt" 239 187 191 65
assert_eq "utf-8	utf-8 bom or valid multi-byte utf-8 sequence" \
  "$(detect_file_encoding_verbose "$TMPDIR/verbose_bom.txt")" "verbose utf-8 bom"

# --- Error handling -------------------------------------------------------

if detect_file_encoding "$TMPDIR/does_not_exist" >/dev/null 2>&1; then
  printf 'not ok - missing file should fail\n'
  FAIL=$((FAIL + 1))
else
  printf 'ok - missing file fails\n'
  PASS=$((PASS + 1))
fi

if detect_file_encoding >/dev/null 2>&1; then
  printf 'not ok - no argument should fail\n'
  FAIL=$((FAIL + 1))
else
  printf 'ok - no argument fails\n'
  PASS=$((PASS + 1))
fi

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
if (( FAIL > 0 )); then
  exit 1
fi
exit 0
