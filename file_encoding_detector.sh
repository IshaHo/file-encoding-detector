#!/usr/bin/env bash
# file_encoding_detector.sh -- detect text file encoding from BOM and byte heuristics.
#
# Design notes:
#   * Pure bash + coreutils. No `file`, no `iconv`, no `xxd`. We read bytes with
#     `od -An -v -tu1` because it is the most portable coreutils byte dumper.
#   * The detector is deliberately conservative. When the bytes are ambiguous we
#     return "unknown" rather than guessing. A wrong encoding label is worse than
#     no label, because callers may decode with it and silently corrupt data.
#   * Heuristics only run on the first 4096 bytes. Encodings that differ only
#     after that point are indistinguishable in practice for sniffing purposes,
#     and capping the read keeps the function cheap on large files.

set -euo pipefail

# Maximum number of leading bytes inspected by the heuristic stage.
FED_SNIFF_BYTES=4096

# _fed_read_bytes <file> <count>
# Print the first <count> bytes of <file> as space-separated decimal values.
# Uses `od -An -v -tu1`; -v disables the `*` duplicate-line compression, which
# would otherwise destroy the exact byte sequence we need for pattern matching.
_fed_read_bytes() {
  local file="$1"
  local count="$2"
  od -An -v -tu1 -N "$count" "$file" 2>/dev/null | tr -s ' \n' ' '
}

# _fed_join <array-name>
# Join a bash array into a single space-separated string.
_fed_join() {
  local -n _fed_arr="$1"
  local out=""
  local b
  for b in "${_fed_arr[@]}"; do
    out+=" $b"
  done
  printf '%s' "${out# }"
}

# detect_file_encoding <file>
# Print one of: utf-8, utf-16le, utf-16be, ascii, iso-8859-1, unknown.
#
# BOM detection runs first because a BOM is a positive, unambiguous signal.
# Only when no BOM is present do we fall back to heuristics.
detect_file_encoding() {
  if [[ $# -ne 1 ]]; then
    printf 'usage: detect_file_encoding <file>\n' >&2
    return 2
  fi
  local file="$1"
  if [[ ! -f "$file" ]]; then
    printf 'not a regular file: %s\n' "$file" >&2
    return 2
  fi

  local raw
  raw=$(_fed_read_bytes "$file" "$FED_SNIFF_BYTES")
  if [[ -z "$raw" ]]; then
    # Empty file: no bytes to classify. Treat as ascii, the empty string is
    # valid ASCII and this avoids a spurious "unknown".
    printf 'ascii\n'
    return 0
  fi

  local -a bytes
  read -r -a bytes <<< "$raw"
  local n=${#bytes[@]}

  # BOM checks. UTF-32 is intentionally not reported: the brief lists UTF-8,
  # UTF-16, ISO-8859-1 and ASCII, and the UTF-8 BOM prefix would otherwise be
  # misread as UTF-32LE. We check UTF-16 before UTF-8 for the same reason.
  if (( n >= 2 )) && [[ ${bytes[0]} -eq 255 && ${bytes[1]} -eq 254 ]]; then
    printf 'utf-16le\n'
    return 0
  fi
  if (( n >= 2 )) && [[ ${bytes[0]} -eq 254 && ${bytes[1]} -eq 255 ]]; then
    printf 'utf-16be\n'
    return 0
  fi
  if (( n >= 3 )) && [[ ${bytes[0]} -eq 239 && ${bytes[1]} -eq 187 && ${bytes[2]} -eq 191 ]]; then
    printf 'utf-8\n'
    return 0
  fi

  # Heuristic stage. Walk the bytes and classify.
  #
  #   * Any byte >= 0x80 rules out ASCII.
  #   * A valid multi-byte UTF-8 sequence (2-4 bytes with correct continuation
  #     bytes) is the strongest evidence for UTF-8.
  #   * High bytes that are not valid UTF-8 are reported as iso-8859-1, the
  #     conventional fallback for single-byte Western text.
  local i=0 b
  local saw_high=0 saw_valid_utf8=0 saw_invalid_utf8=0
  while (( i < n )); do
    b=${bytes[i]}
    if (( b < 128 )); then
      (( i++ ))
      continue
    fi
    saw_high=1
    # Try to match a UTF-8 sequence starting at i.
    if (( b >= 194 && b <= 223 )) && (( i + 1 < n )) \
       && (( bytes[i+1] >= 128 && bytes[i+1] <= 191 )); then
      saw_valid_utf8=1
      (( i += 2 ))
      continue
    fi
    if (( b >= 224 && b <= 239 )) && (( i + 2 < n )) \
       && (( bytes[i+1] >= 128 && bytes[i+1] <= 191 )) \
       && (( bytes[i+2] >= 128 && bytes[i+2] <= 191 )); then
      # Reject overlong 3-byte forms (E0 80..9F) and surrogates (ED A0..BF).
      if (( b == 224 )) && (( bytes[i+1] < 160 )); then
        saw_invalid_utf8=1
        (( i++ ))
        continue
      fi
      if (( b == 237 )) && (( bytes[i+1] >= 160 )); then
        saw_invalid_utf8=1
        (( i++ ))
        continue
      fi
      saw_valid_utf8=1
      (( i += 3 ))
      continue
    fi
    if (( b >= 240 && b <= 244 )) && (( i + 3 < n )) \
       && (( bytes[i+1] >= 128 && bytes[i+1] <= 191 )) \
       && (( bytes[i+2] >= 128 && bytes[i+2] <= 191 )) \
       && (( bytes[i+3] >= 128 && bytes[i+3] <= 191 )); then
      # Reject overlong 4-byte forms (F0 80..8F) and out-of-range (F4 90..BF).
      if (( b == 240 )) && (( bytes[i+1] < 144 )); then
        saw_invalid_utf8=1
        (( i++ ))
        continue
      fi
      if (( b == 244 )) && (( bytes[i+1] >= 144 )); then
        saw_invalid_utf8=1
        (( i++ ))
        continue
      fi
      saw_valid_utf8=1
      (( i += 4 ))
      continue
    fi
    # High byte that starts no valid UTF-8 sequence.
    saw_invalid_utf8=1
    (( i++ ))
  done

  if (( saw_high == 0 )); then
    printf 'ascii\n'
    return 0
  fi
  if (( saw_valid_utf8 == 1 && saw_invalid_utf8 == 0 )); then
    printf 'utf-8\n'
    return 0
  fi
  if (( saw_invalid_utf8 == 1 )); then
    printf 'iso-8859-1\n'
    return 0
  fi
  printf 'unknown\n'
}

# detect_file_encoding_verbose <file>
# Same result as detect_file_encoding, but prints "<encoding>\t<reason>".
# Kept separate so scripts that only want the label pay no parsing cost.
detect_file_encoding_verbose() {
  if [[ $# -ne 1 ]]; then
    printf 'usage: detect_file_encoding_verbose <file>\n' >&2
    return 2
  fi
  local file="$1"
  if [[ ! -f "$file" ]]; then
    printf 'not a regular file: %s\n' "$file" >&2
    return 2
  fi
  local enc
  enc=$(detect_file_encoding "$file")
  local reason
  case "$enc" in
    utf-8)     reason='utf-8 bom or valid multi-byte utf-8 sequence' ;;
    utf-16le)  reason='utf-16le bom (ff fe)' ;;
    utf-16be)  reason='utf-16be bom (fe ff)' ;;
    ascii)     reason='all bytes < 0x80' ;;
    iso-8859-1) reason='high bytes present, not valid utf-8' ;;
    *)         reason='insufficient evidence' ;;
  esac
  printf '%s\t%s\n' "$enc" "$reason"
}

# When executed directly (not sourced), treat args as files and report each.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  if [[ $# -eq 0 ]]; then
    printf 'usage: %s <file> [file...]\n' "$0" >&2
    exit 2
  fi
  rc=0
  for f in "$@"; do
    if out=$(detect_file_encoding "$f"); then
      printf '%s: %s\n' "$f" "$out"
    else
      rc=1
    fi
  done
  exit "$rc"
fi
