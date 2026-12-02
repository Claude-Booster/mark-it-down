# Quality rules

## Canonical Markdown

- UTF-8, LF, final newline, NFC. Forbidden control characters and invisible direction marks are removed and counted (`CONTROL_CHARS_REMOVED`).
- At most one blank line between blocks; trailing whitespace trimmed except an intentional two-space hard break.
- Unordered `-`, ordered `1.`, four spaces per nesting level.
- Fenced code uses a fence longer than any backtick run inside; a language label only when detected and safe.
- Tables: GFM pipe table only when rectangular, at most 50 columns and 1,000 rows; otherwise labeled list plus `TABLE_IRREGULAR`.
- Links: `https` and `mailto` always; `http` only when policy permits; relative links kept. Other schemes are removed (`UNSAFE_LINK_REMOVED`). Tracking parameters (`utm_*`, `fbclid`, `gclid`, `mc_eid`, `msclkid`) are stripped from HTML links.
- No embedded data URIs (`DATA_URI_REMOVED`). Markdown comments are removed (`COMMENT_REMOVED`) unless preserved by request.
- One H1 only when the source has one; never invented.
- Modes: faithful (default), compact (drops rules and adjacent duplicate blocks), knowledge-base (same as faithful in this build).

## Signals and thresholds (defaults in `config/defaults.yaml`; calibrate on your corpus)

| Signal | Rule | Outcome |
|---|---|---|
| Empty output from non-empty source | any | fail: `CONVERSION_LOW_CONFIDENCE` (EMPTY_OUTPUT) |
| Replacement character ratio | above 0.01 | fail (REPLACEMENT_CHARS) |
| Text coverage (3-word shingles, text sources) | below 0.9 | fail (LOW_TEXT_COVERAGE) |
| Table delimiter or column count invalid | per block | repair candidate: `TABLE_DELIMITER_INVALID`, `TABLE_NOT_RECTANGULAR` |
| Unclosed fence | any | deterministic close, `FENCE_AUTOCLOSED` |
| Single-character line ratio | above 0.3 (10+ lines) | warning `SINGLE_CHAR_LINES` |
| Heading level jump | any | warning `HEADING_LEVEL_JUMP` (never repaired silently) |
| Invalid link | any | warning `INVALID_LINK` |
| Duplicate block ratio | above 0.5 | warning `DUPLICATE_BLOCKS` |
| Main content under `min_main_content_chars` | HTML | deterministic fallback to whole-document, `FALLBACK_WHOLE_DOCUMENT` |

## Gate order

Deterministic adapter, then one deterministic fallback, then rescore. A repair candidate with AI off stays in the output with an `UNREPAIRED_<code>` warning. Final lint enforces LF, final newline, no control characters, closed fences, safe links, size cap; failure gives `OUTPUT_VALIDATION_FAILED`.

## Other warning codes

`TABLE_MERGED_CELLS`, `IMAGE_PLACEHOLDER`, `IMAGE_EXTRACTION_UNSUPPORTED`, `HEADER_FOOTER_DROPPED`, `LAYOUT_COLUMNS_OR_TABLES_UNSUPPORTED`, `FONT_UNDECODABLE`, `EMPTY_PAGES`, `IMAGES_NOT_EXTRACTED`, `UNSUPPORTED_FILTER`, `PDF_STREAM_CORRUPT`, `HTML_REMOVED`, `EXTENSION_MISMATCH`, `ENCODING_FALLBACK_CP1252`, `ACTIVE_CONTENT_REMOVED`, `AI_SKIPPED_SENSITIVE_SECTION`, `AI_BUDGET_EXCEEDED`, `AI_OUTPUT_REJECTED`, `AI_PROVIDER_FAILURE`.
