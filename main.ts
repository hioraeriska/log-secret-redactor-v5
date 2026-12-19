// Fastest log secret redactor: mask API keys, emails and card numbers.
// The three replacements run in the brief's exact order, because what an
// earlier pass writes is visible to the later ones (a key inside an email
// local part, a card glued to an email's last letter).
//
// The whole file is handled as a latin1 string: every pattern character is
// ASCII, latin1 maps bytes 0-255 one to one, so non-ASCII bytes pass
// through untouched and the output is byte-for-byte the input outside the
// replaced spans.
//
// Keys and cards use the brief's own regular expressions, which V8 scans
// quickly. The email pattern is the slow one as a regex: its local part
// makes the engine try a match at every word in the log. Instead the
// email pass anchors on '@' with indexOf, expands left over the local
// characters, then reads the domain exactly as the regex would: the
// domain run is [A-Za-z0-9.-]+, the literal dot is the rightmost one in
// that run with at least one domain character before it and at least two
// letters after it, and the match ends at the end of that letter run.

import { readFileSync, writeFileSync, readdirSync } from 'node:fs';

const inDir = process.env.MAKEFUN_INPUT_DIR ?? '/input';
const outDir = process.env.MAKEFUN_OUTPUT_DIR ?? '/output';
const name = readdirSync(inDir)[0];
let s = readFileSync(inDir + '/' + name).toString('latin1');

// Pass 1: API keys.
s = s.replace(/(?:sk|pk|mfk)_[-\w]{12,}/g, '[KEY]');

// Character classes for the email pass, as 256-entry tables.
const LOCAL = new Uint8Array(256);
const DOMAIN = new Uint8Array(256);
const LETTER = new Uint8Array(256);
for (let c = 48; c <= 57; c++) { LOCAL[c] = 1; DOMAIN[c] = 1; }
for (let c = 65; c <= 90; c++) { LOCAL[c] = 1; DOMAIN[c] = 1; LETTER[c] = 1; }
for (let c = 97; c <= 122; c++) { LOCAL[c] = 1; DOMAIN[c] = 1; LETTER[c] = 1; }
LOCAL[46] = 1; // .
LOCAL[95] = 1; // _
LOCAL[37] = 1; // %
LOCAL[43] = 1; // +
LOCAL[45] = 1; // -
DOMAIN[46] = 1; // .
DOMAIN[45] = 1; // -

// Pass 2: emails, anchored on '@'.
{
  const n = s.length;
  let parts = null;
  let prev = 0;
  let pos = 0;
  for (;;) {
    const at = s.indexOf('@', pos);
    if (at < 0) break;
    let start = at;
    while (start > prev && LOCAL[s.charCodeAt(start - 1)]) start--;
    if (start === at) { pos = at + 1; continue; }
    let j = at + 1;
    while (j < n && DOMAIN[s.charCodeAt(j)]) j++;
    let end = -1;
    for (let p = j - 1; p > at + 1; p--) {
      if (s.charCodeAt(p) === 46 && LETTER[s.charCodeAt(p + 1)] && LETTER[s.charCodeAt(p + 2)]) {
        end = p + 3;
        // Letters are a subset of DOMAIN, so the letter run cannot pass j.
        while (end < j && LETTER[s.charCodeAt(end)]) end++;
        break;
      }
    }
    if (end < 0) { pos = at + 1; continue; }
    if (!parts) parts = [];
    parts.push(s.slice(prev, start), '[EMAIL]');
    prev = end;
    pos = end;
  }
  if (parts) {
    parts.push(s.slice(prev));
    s = parts.join('');
  }
}

// Pass 3: 16-digit card sequences.
s = s.replace(/\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b/g, '[CARD]');

const outName = name.endsWith('.in') ? name.slice(0, -3) + '.out' : name + '.out';
writeFileSync(outDir + '/' + outName, Buffer.from(s, 'latin1'));
