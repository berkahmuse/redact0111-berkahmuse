// Fastest Log Secret Redactor — @berkahmuse entry.
// Revision note: marker-gated key pass and @-anchored email pass keep the
// transform linear on long word runs; card pass uses digit-explicit regex.
// makefun anchor 6caac4d50ece295abce755b7193ffcb6aa19cfc7 round 34880532
//
// Semantics are exactly, in order:
//   s.replace(/(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g, '[KEY]')
//    .replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '[EMAIL]')
//    .replace(/\b(?:\d{4}[- ]?){3}\d{4}\b/g, '[CARD]')
// Speed comes from how each pass is executed, never from changing what matches:
//  - The file is read/written as latin1, so every byte maps 1:1 to a char.
//    All pattern characters are ASCII and every byte of a multi-byte UTF-8
//    character is >= 0x80, so no match can start or end inside one and all
//    other bytes pass through untouched (CRLF, missing final newline, ...).
//  - Keys: the spec regex itself, skipped when no "k_" marker exists.
//  - Emails: the regex backtracks quadratically on long word runs with no
//    '@', so this pass anchors on '@' instead. For each '@' in order, the
//    local part is the maximal [A-Za-z0-9._%+-] run ending at it (the regex
//    is greedy and cannot cross a previous '@'), and the domain match is
//    the rightmost dot in the maximal [A-Za-z0-9.-] run after it that is
//    followed by at least two letters (exactly where the regex's greedy
//    domain part finishes backtracking), taking the whole letter run.
//    The first '@' that yields a match gives the regex's leftmost match;
//    scanning resumes at the match end, as with the g flag.
//  - Cards: the spec regex with \d{4} spelled out digit by digit, which
//    V8 runs faster than the counted repetition; the language is identical.
import { readFileSync, writeFileSync, readdirSync, mkdirSync } from 'node:fs';

function redactEmails(s) {
  const n = s.length;
  let parts = null;
  let last = 0; // output is copied up to here; also the search floor
  let pos = 0;
  for (;;) {
    const i = s.indexOf('@', pos);
    if (i < 0) break;
    // Local part: maximal run of [A-Za-z0-9._%+-] ending just before '@'.
    let a = i - 1;
    while (a >= last) {
      const c = s.charCodeAt(a);
      if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122) ||
          (c >= 48 && c <= 57) || c === 46 || c === 95 ||
          c === 37 || c === 43 || c === 45) a--;
      else break;
    }
    a++;
    if (a === i) { pos = i + 1; continue; } // empty local part
    // Domain run: maximal [A-Za-z0-9.-] starting just after '@'.
    let j = i + 1;
    while (j < n) {
      const c = s.charCodeAt(j);
      if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122) ||
          (c >= 48 && c <= 57) || c === 46 || c === 45) j++;
      else break;
    }
    // Rightmost dot (with >= 1 domain char before it) followed by >= 2 letters.
    let end = -1;
    for (let p = j - 1; p >= i + 2; p--) {
      if (s.charCodeAt(p) === 46) {
        let q = p + 1;
        while (q < j) {
          const c = s.charCodeAt(q);
          if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122)) q++;
          else break;
        }
        if (q - p >= 3) { end = q; break; }
      }
    }
    if (end < 0) { pos = i + 1; continue; }
    if (!parts) parts = [];
    parts.push(s.slice(last, a), '[EMAIL]');
    last = end;
    pos = end;
  }
  if (!parts) return s;
  parts.push(s.slice(last));
  return parts.join('');
}

function redact(s) {
  if (s.includes('k_')) {
    s = s.replace(/(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g, '[KEY]');
  }
  s = redactEmails(s);
  s = s.replace(/\b\d\d\d\d[- ]?\d\d\d\d[- ]?\d\d\d\d[- ]?\d\d\d\d\b/g, '[CARD]');
  return s;
}

let names = null;
try { names = readdirSync('/input'); } catch { names = null; }
if (names && names.length > 0) {
  const name = names[0];
  const out = redact(readFileSync('/input/' + name, 'latin1'));
  try {
    writeFileSync('/output/' + name.replace(/\.in$/, '.out'), out, 'latin1');
  } catch {
    mkdirSync('/output', { recursive: true });
    writeFileSync('/output/' + name.replace(/\.in$/, '.out'), out, 'latin1');
  }
} else {
  // Sample-check fallback: stdin -> stdout.
  writeFileSync(1, redact(readFileSync(0, 'latin1')), 'latin1');
}
