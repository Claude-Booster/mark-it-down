# Format support

Detection uses byte signatures. The extension is advisory: a mismatch adds the warning `EXTENSION_MISMATCH` and never selects an adapter by itself.

| Detected format | Adapter in this build | Status |
|---|---|---|
| TXT, logs | built-in text adapter (BOM and UTF-8 detection, cp1252 fallback with a warning, setext headings, bullets, numbered lists) | Implemented |
| Markdown | built-in: strips comments, script and style blocks, unsafe link schemes; normalizes whitespace idempotently | Implemented |
| HTML | built-in inert parser, main-content mode first, whole-document fallback | Implemented |
| CSV | built-in, pipe table or labeled list when irregular | Implemented |
| JSON | built-in, headings, bullet lists, tables for uniform records | Implemented |
| XML | built-in, DTDs and entity declarations rejected | Implemented |
| DOCX | native: zipfile plus xml.etree; heading styles (Title, Heading 1-6, outline levels, based-on chains), nested bullet and numbered lists, GFM tables (labeled list plus `TABLE_MERGED_CELLS` when merged), https/http/mailto links, bold, italic, code runs, footnotes and endnotes as GFM notes under a Notes heading, image placeholders, tracked deletions excluded, header and footer parts dropped | Implemented |
| PDF with a text layer | native: stdlib scanner and interpreter; Flate, ASCIIHex, ASCII85 filters; object streams; text operators; ToUnicode maps; line and paragraph rebuild; heading inference by font size; repeated header and footer removal; page limit | Implemented, with limits below |
| Scanned or image-only PDF | would need local OCR | `OCR_UNAVAILABLE`; no text is ever invented |
| PPTX, XLSX, ODT, EPUB, RTF | optional MarkItDown or Docling adapters | Not installed: `DEPENDENCY_UNAVAILABLE` |
| Legacy DOC, XLS, PPT | approved legacy adapter only | `LEGACY_ADAPTER_UNAVAILABLE` |
| Encrypted PDF or Office | never processed | `ENCRYPTED_INPUT` |
| Signed PDF or OOXML | needs human review | `SIGNED_INPUT_REQUIRES_REVIEW` |
| Archives, images, executables | not supported | `UNSUPPORTED_FORMAT` |

## Native DOCX and PDF limits

DOCX: comments, text boxes, SmartArt, equations, and embedded objects are not extracted; images are placeholders only and nothing is extracted to disk; nested tables are flattened into the cell text; list numbering restarts are not tracked.

PDF: objects are found by scanning, so a damaged cross-reference table does not matter. Text order follows drawing order, so multi-column pages and complex tables are not reconstructed (the warning `LAYOUT_COLUMNS_OR_TABLES_UNSUPPORTED` is raised when wide gaps repeat). Fonts without a Unicode map are skipped and counted (`FONT_UNDECODABLE`); if too much is lost the run fails with `CONVERSION_LOW_CONFIDENCE`. LZW, image filters, and predictor-coded streams are unsupported (`UNSUPPORTED_FILTER`). Encrypted files stop with `ENCRYPTED_INPUT`. Right-to-left and vertical text, tagged-structure reading order, and annotations are not handled. Width estimates are approximate, so spacing between separate text runs is heuristic. Header and footer removal needs three or more pages and pages of more than four lines, and can remove a legitimately repeated line.

## Optional adapters

These are documented, never imported, and carry no pins or hashes in this build. Selecting versions and recording hashes is the adopting enterprise's step (see `requirements.lock`).

- Microsoft MarkItDown (MIT): use only narrow local or stream conversion, plugins disabled, never an arbitrary URL.
- Trafilatura: feed already-fetched inert HTML only. The built-in HTML adapter replaces it in this build.
- Docling (MIT): pre-provision and pin models; no runtime downloads.
- PyMuPDF (AGPL or commercial), OCRmyPDF, Pandoc: excluded from the baseline; need legal or sandbox approval.

## Preservation notes

Headings, nested lists, tables, links, code with a fence longer than any inner fence, and Unicode (NFC) are preserved. DOCX footnotes and endnotes are extracted; PDF and HTML footnotes are not. Merged-cell tables become labeled lists, and images are never extracted to disk. Images are dropped unless `--include-images` keeps a safe URL reference; data URIs are always removed.
