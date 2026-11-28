# file-encoding-detector

Detect whether a text file is UTF-8, UTF-16LE, UTF-16BE, ASCII, or ISO-8859-1 by inspecting its byte order mark and leading bytes.

```bash
source ./file_encoding_detector.sh

detect_file_encoding sample.txt
# => utf-8

detect_file_encoding_verbose sample.txt
# => utf-8	utf-8 bom or valid multi-byte utf-8 sequence
```

The two exported functions are `detect_file_encoding <file>` and `detect_file_encoding_verbose <file>`. Both print a label to stdout and return 0 on success. The verbose form appends a tab and a short human-readable reason. Passing a missing file or the wrong number of arguments writes a message to stderr and returns 2.

## Why this exists

Shell scripts often need to know how to decode a file before handing it to `iconv`, `awk`, or a downstream tool. The obvious answer is to shell out to `file`, but `file` is not always installed and its output format varies between distributions. This library reads the bytes itself with `od -An -v -tu1`, so it depends only on coreutils and bash builtins.

The trade-off is scope. The detector only inspects the first 4096 bytes and only recognises the four encodings named above. It does not attempt to distinguish ISO-8859-1 from Windows-1252 or other single-byte code pages, because those differ in only a handful of byte values and a heuristic that guesses between them is more likely to be wrong than useful. When the bytes are ambiguous it returns `unknown` rather than inventing a label.

## The awkward edge

A file that contains valid UTF-8 in its first bytes followed by a stray high byte will be reported as `iso-8859-1`, not `unknown`. This is intentional: a single invalid byte anywhere in the inspected window means the file is not valid UTF-8, and ISO-8859-1 is the conventional fallback for single-byte Western text. If you need stricter behaviour, check the result against your own expectations before decoding.
