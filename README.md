# Fastest Log Secret Redactor: Mask PII & Keys

Entry for the make.fun bounty `u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f` (sponsor: bryanphan). Paid places: top 3, deadline 2026-12-20T06:00:00Z.

[![bounty](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/leaderboard?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/hioraeriska/log-secret-redactor-v5/rank.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/leaderboard?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/hioraeriska/log-secret-redactor-v5/reward.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/leaderboard?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)

## Approach

`main.ts` reads the single file in `/input` (or `MAKEFUN_INPUT_DIR`) as latin1, so every byte round-trips exactly, and applies the brief's three replacements in order:

1. API keys `/(?:sk|pk|mfk)_[-\w]{12,}/g` become `[KEY]`.
2. Emails become `[EMAIL]`. This pass anchors on `@` instead of running the email regex over the whole log, because the regex local part makes V8 try a match at every word. The anchored scan expands left over local characters and reads the domain with the same greedy rules as the pattern, so the result is identical.
3. Card sequences `/\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b/g` become `[CARD]`.

The result is written to `/output` (or `MAKEFUN_OUTPUT_DIR`) with the `.in` suffix swapped for `.out`. On the public practice log (1.8 MB) the full pipeline runs in about 10 ms locally, versus about 72 ms for the three plain regex replaces, with byte-identical output.
