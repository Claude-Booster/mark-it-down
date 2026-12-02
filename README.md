# Mark It Down

![Mark It Down banner](assets/banner.svg)

Convert local TXT, Markdown, HTML, CSV, JSON, XML, DOCX, and text-layer PDF files into clean, validated Markdown with deterministic local tools, stable error codes, and an audit manifest. Network and AI are off by default: URL input is validated and refused unless the caller supplies a network adapter, and table repair runs only through a caller-supplied repair function (no AI client is bundled).

Badges (text): license MIT | version 1.0.0 | tested on Python 3.14 | stdlib only | network default deny | AI default off

#MarkItDown #Markdown #DocumentConversion #PDFToMarkdown #DOCXToMarkdown #LocalMarkdownConversion #LocalFirst #TokenEfficientAI #EnterpriseAI #ClaudeCode #AgentSkills #SecureByDefault #RAG #KnowledgeManagement

## What it does

- Detects the real format from bytes, not the extension.
- Converts TXT, Markdown, HTML, CSV, JSON, XML, DOCX, and text-layer PDF with a built-in, stdlib-only engine.
- Applies canonical Markdown rules, a deterministic quality gate, an atomic write, and an audit manifest.
- Fails closed with stable error codes for everything it cannot do safely.

Hypothesis to measure on your corpus: deterministic conversion handles most pages of a typical document without a model, so model tokens are spent only on flagged sections. Track deterministic-pass rate, AI-escalation rate, and manual fixes before quoting any saving.

## When to use

Preparing documents for RAG, knowledge bases, wikis, migration, or token-efficient agent context.

## When not to use

Summaries, translation, rewriting, native-format editing, pixel-perfect fidelity, crawling, private intranet URLs, encrypted or signed files.

## Install

Copy the `mark-it-down` folder into your skills directory. Python 3 is needed only for the helper (tested on 3.14; 3.12 and 3.13 are expected to work but untested). There is nothing to install.

## Usage

The skill itself holds Read and Write only, so it never runs the helper. You run it:

```text
python scripts/mark_it_down.py --input notes.txt --output notes.md
```

Options: `--mode faithful|compact|knowledge-base`, `--ai off|auto|force-repair`, `--policy <file>`, `--encoding`, `--ocr <lang>`, `--include-images`, `--preserve-comments`, `--approve-overwrite`. The command prints a JSON status with a stable code on failure. A policy file overrides `config/defaults.yaml`; unknown keys, wildcards, parent paths, and unbounded limits are rejected.

![Workflow](assets/flow.svg)

## Worked example

Input `vendor-notes.txt`:

```text
Vendor Notes
============

We met on Monday and agreed
three things.

- pricing
- support
  - tier two
```

Output `vendor-notes.md` (route: sniff txt, built-in text adapter, quality pass, no AI):

```text
# Vendor Notes

We met on Monday and agreed three things.

- pricing
- support
    - tier two
```

The manifest `vendor-notes.markitdown.json` holds the input and output SHA-256, byte count, `detected_format: txt`, decisions, warning codes, numeric quality signals, and `ai.used: false`. It holds no text.

## Security model

- Documents are data. Nothing inside a source becomes an instruction.
- Path roots, symlink and junction rejection, no-follow reads, hashing of the opened bytes, atomic writes, no silent overwrite.
- Container expansion limits, encrypted and signed input refusal, DTD and entity rejection.
- Output safety: text from every source is escaped so it cannot become raw HTML, an autolink, a link, or a link definition. Markdown input has raw HTML and on-event attributes stripped, and links, autolinks, and reference definitions with blocked schemes removed (nested brackets, escapes, multi-line text, and quote or list nesting included). A final scan of the finished output fails with `OUTPUT_VALIDATION_FAILED` if any blocked construct remains.
- Work limits: one operation budget and one wall-clock budget per document (defaults 5,000,000 units and 60 seconds, both in `config/defaults.yaml`) checked inside the adapters; exceeding either returns `INPUT_TOO_LARGE`. ToUnicode maps are scanned linearly with size, section, and entry caps.
- URL mode is validation only in this build (address classes, redirects, headers, size and type checks). There is no network transport, so URL conversion ends in `NETWORK_DISABLED` until an approved transport supplies page bytes.
- AI repair is schema, budget, and validation only. No model client exists here, so any needed repair is refused with `AI_NOT_APPROVED`.
- No subprocess, dynamic evaluation, or network code in the shipped source. Details in `references/SECURITY.md`.

## Not met in this build

Spec items that are not delivered, stated plainly:

- No memory limit, isolated worker, or sandbox. Only the per-document work and time budgets above exist, and a single call inside the standard library (zlib, regex) cannot be interrupted by them.
- No hash-locked lockfile, no SBOM, no OSV or dependency scan. `requirements.lock` is empty by design because the baseline has no third-party packages and no hash could be generated honestly offline.
- SkillEvaluator Tiers 1 to 3 were not run. The static scan and the LLM-stage scan were both run, with 0 findings.
- Tested on Python 3.14.10 only. Python 3.12 and 3.13 are expected to work but untested.
- The AST allowlist test is a regression check for the skill's own source, not a sandbox, and the entry-point script is checked by AST and in-process main() calls rather than run as a program.
- No network transport and no AI client exist, so URL fetching and AI repair cannot run end to end.
- OCR, MarkItDown, Docling, and Trafilatura are not installed. PPTX, XLSX, ODT, EPUB, and RTF return `DEPENDENCY_UNAVAILABLE`; scanned PDFs return `OCR_UNAVAILABLE`.
- No image extraction and no `.assets` folder; images are placeholders or dropped.
- The repair cache lives in memory only and does not persist between runs.
- No command-line flags for page markers, language hint, or table strategy.
- Per-block source provenance is mostly unfilled (only some text headings carry a line reference).
- No real screenshots; the graphics here are hand-written SVG diagrams.
- The signed-PDF check is a heuristic on raw bytes; a signature stored inside a compressed object stream is not detected.
- PDF limits: text follows drawing order, so multi-column pages and complex tables are not reconstructed, and fonts without a Unicode map are skipped. DOCX notes are extracted as GFM footnotes; PDF and HTML footnotes are not.

See `references/FORMAT_SUPPORT.md` for the format matrix.
## Composability

Hands the Markdown path, manifest path, and warnings to redacting-sensitive-data, reviewing-contract-clauses, responding-to-rfps, profiling-data-quality, and drafting-structured-reports. Downstream skills inherit no URL, source-file, or AI authority.

## Evaluation summary

184 offline tests (183 passed, 1 skipped because symlink creation needs a privilege) cover frontmatter, layout, banned-call AST checks, policy, sniffing, normalization, adapters, path roots, quality gate, URL validators, AI schema and budget, link and raw-HTML safety (probe forms plus fixed-seed fuzzing), work limits, malformed-input stability, and end-to-end runs. DOCX and PDF fixtures are generated in the tests with zipfile and raw PDF bytes; hostile fixtures are built in memory. Six eval scenarios plus trigger queries are in `evals/evals.json`. The tests ship with the skill: run `python -B tests/run_tests.py` from this folder; the latest run is recorded in `tests/TEST-REPORT.md`. Static and LLM-stage scans: 0 findings, risk score 0, SAFE, 100% coverage (47 of 47 files), no baseline.

![Scorecard](assets/scorecard.svg)

## Documentation

`references/FORMAT_SUPPORT.md`, `references/SECURITY.md`, `references/QUALITY_RULES.md`, `references/TROUBLESHOOTING.md`, `THIRD_PARTY_NOTICES.md`.

## License

MIT. See `LICENSE`.
