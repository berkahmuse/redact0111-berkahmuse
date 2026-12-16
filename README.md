# Fastest Log Secret Redactor: Mask PII & Keys

[![make.fun](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/c/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/berkahmuse/redact0111-berkahmuse/rank.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/berkahmuse/redact0111-berkahmuse/reward.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
![Node.js 22](https://img.shields.io/badge/node-22-green)
![License: MIT](https://img.shields.io/badge/license-MIT-blue)

Entry by **@berkahmuse** for the make.fun bounty
[u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f](https://make.fun/c/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f).

`main.ts` (run as `node main.ts`, Node.js standard library only) reads the
single log in `/input/<id>.in` and writes the sanitized log to
`/output/<id>.out`, byte for byte except for the replacements, applied in
the brief's order:

1. `/(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g` → `[KEY]`
2. `/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g` → `[EMAIL]`
3. `/\b(?:\d{4}[- ]?){3}\d{4}\b/g` → `[CARD]`

## Why it is fast

- **latin1 I/O**: every byte maps 1:1 to a char. All pattern characters are
  ASCII and every byte of a multi-byte UTF-8 character is ≥ 0x80, so matches
  can never start or end inside one, and all other bytes (CRLF, a missing
  final newline, accents, emoji) pass through untouched. No UTF-8
  decode/encode round trip.
- **Keys**: the spec regex itself, skipped entirely when no `k_` marker
  exists in the text.
- **Emails**: the spec regex backtracks quadratically on long word runs
  containing no `@`. This pass anchors on `@` instead: the local part is the
  maximal allowed run ending at the `@`, and the domain ends at the
  rightmost dot followed by at least two letters — exactly where the
  regex's greedy domain part finishes backtracking. Same leftmost matches,
  same ends, verified against the regex by fuzzing.
- **Cards**: the spec regex with `\d{4}` spelled out digit by digit, which
  V8 executes faster than the counted repetition; the matched language is
  identical.

On the 1.8 MB practice log the whole transform takes roughly 13 ms
(best of repeated runs, local machine), versus ~96 ms for the three plain
regex replaces on a latin1 string and ~140 ms through UTF-8.
