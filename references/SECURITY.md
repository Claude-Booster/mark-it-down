# Security model

## Trust boundaries

- Documents and HTML pages are untrusted data. Nothing in them becomes an instruction.
- The skill declares Read and Write only. The helper is run by the user or by CI, not by the skill.
- Local mode opens no sockets. The helper has no network transport at all in this build.

## Local path controls

Roots come from policy (`allowed_input_roots`, `allowed_output_roots`). Paths are made absolute, checked for containment, and every component below the root is checked for symbolic links and junctions (`SYMLINK_REJECTED`). Reads use no-follow open where the OS supports it, check type and size on the opened descriptor, and hash the bytes actually read. Writes go to a temporary sibling, then an atomic replace. Overwrite needs both policy and the explicit approval flag (`OUTPUT_EXISTS` otherwise). Output may not equal the source.

## Output safety and work limits

All text taken from a source is escaped so it cannot become raw HTML, an autolink, a link, or a reference definition. Markdown input is cleaned: raw tags and on-event attributes are stripped, and links, autolinks, and definitions with blocked schemes are removed, including nested brackets, escapes, multi-line text, entity-encoded schemes, and quote or list nesting. Link destinations are decoded before the scheme check. A final scan counts anything blocked left in the output and fails with `OUTPUT_VALIDATION_FAILED`. The scanners are single pass with bounded work; when the bound is hit the link syntax is neutralized.

Each document gets one operation budget and one wall-clock budget (`max_work_units`, `max_seconds`), checked in adapter loops. They return `INPUT_TOO_LARGE`. A single standard-library call (zlib, a regex) cannot be interrupted, so stream size caps remain the bound there. There is no memory limit or isolated worker.

## Signed PDFs

The signed-PDF check searches raw bytes for signature markers. It is a heuristic: a signature kept in a compressed object stream is not detected.

## Containers

Every ZIP-based input (DOCX, PPTX, XLSX, ODT, EPUB) is inspected before routing: member count, expansion ratio, encrypted members, digital signature parts, and type identification. Only DOCX is then parsed; the other types stop with `DEPENDENCY_UNAVAILABLE`. Encrypted members and signatures stop the run.

## URL mode (validation only)

This build validates; it does not fetch. `NETWORK_DISABLED` is the default and the final result of the fetch entry point. The pure validators cover: one parser, no credentials, fragments, control characters, or non-HTTPS schemes; allowed ports; domain allowlist; alternate numeric IP encodings; blocked address classes (loopback, private, link-local, multicast, unspecified, reserved, carrier-grade NAT, IPv4-mapped, NAT64 and 6to4 embeddings, metadata endpoints) checked with the `ipaddress` module on addresses a separately approved transport supplies; DNS rebinding drift; redirect limits and HTTPS downgrade; minimal request headers; content-type, encoding, and size limits. A future transport must pin connections to the validated addresses and keep certificate verification on.

## AI boundary

No model client exists in this build. The repair module defines the request and response schema and the budget. The request carries only: task, defect code, one bounded section, small structure metadata, the output schema, and a fixed instruction. No path, tools, history, or other sections. Defaults: 4,000 input and 1,500 output tokens per request; 12 requests, 20,000 input and 8,000 output tokens per document; policy can only lower them. Sections matching generic credential patterns are withheld. Model output is rejected for lost or new words, new links, active or hidden content, oversized text, or malformed Markdown; the deterministic block is kept. Provider failure never triggers a different provider.

## Logging and manifest

The manifest holds hashes, byte counts, format, route decisions, warning codes, numeric quality signals, policy id, token counts, and timing. It excludes source text, prompts, responses, URL queries, and full paths.

## Reporting

Report suspected issues to the skill owner through the normal internal security channel. Do not attach real documents.
