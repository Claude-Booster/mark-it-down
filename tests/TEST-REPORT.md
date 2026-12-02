# Test report: mark-it-down (MIT licensed)

Run from the skill folder (the tests live in this folder, `tests/`): `python -B tests/run_tests.py` (Python 3.14.10 locally; code uses only 3.12-compatible features).

Result: 184 tests, 183 passed, 0 failed, 1 skipped.
Skipped: the symbolic-link test, because creating symlinks needs a privilege this account lacks. The Windows junction test ran and passed, so link rejection is verified for junctions only.

Native DOCX and PDF coverage: golden conversion, headings, nested lists, tables, merged tables, links (unsafe removed, tracking stripped), run formatting, footnotes and endnotes, tracked changes, image placeholders, zip bomb, member-count limit, XXE (including UTF-16), traversal member names, corrupt and encrypted inputs, PDF Flate/ASCIIHex/ASCII85, object streams, form XObjects, text operators, ToUnicode maps, undecodable fonts, header/footer removal, column warning, image-only and empty pages, encrypted marker, Flate bomb cap, page limit, injection text, idempotent second pass, end-to-end manifest.

Coverage by area: package and frontmatter (MIT license, allowed-tools, layout, forbidden text, hidden characters, banned-call and banned-import AST scan with probe forms, stable error codes, evals schema); policy validation; byte sniffing (misleading extensions, containers, bombs, encrypted, signed, legacy, encodings); normalization and link safety; adapters (txt, md, html, csv, json, xml, hostile XML); path roots, no-follow reads, atomic write, overwrite, fuzz; quality gate and lint; URL validators (blocked address classes, numeric encodings, rebinding, redirects, headers, response limits) using supplied addresses only; RFC 3986 helper; AI schema, budget, rejection, cache, secret withholding; end-to-end runs, manifest redaction, restart and filesystem-diff checks, and an in-process run of the command-line main function (exit codes and JSON output).

Hostile fixtures, markup probes and sensitive-looking addresses are built in memory from word lists; none is committed. The tests live in this folder and are scanned and published with the skill.

Static scan and LLM-stage scan (SkillSpector 2.13.7, full folder, no baseline, provider claude_cli): both run, 100% coverage (47 of 47 files fully inspected), findings 0, risk score 0, SAFE, analysis complete.

Not achievable offline and not tested: live HTTP/DNS behavior (no transport exists), OCR, third-party DOCX/PDF adapters, and real-world PDFs from other producers (only generated fixtures were used), SkillEvaluator Tiers 1 to 3 (not run), dependency hash and OSV checks.

Review round additions: linear-time ToUnicode parsing, per-document work and time budgets, link and raw-HTML safety (probe forms, adversarial size cases, two fixed-seed fuzzers), malformed-input stability, ASCII85 size check. Static and LLM-stage scans: 0 findings each, SAFE, complete, no baseline.
