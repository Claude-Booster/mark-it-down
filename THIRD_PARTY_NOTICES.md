# Third-party notices

The built-in conversion path, including the native DOCX (zipfile, xml.etree) and PDF (zlib, re) adapters, uses the Python standard library only. No third-party code is bundled or imported.

Optional adapters named in the documentation are not included. If an adopting enterprise provisions them, record the approved version, source, and license here:

| Component | Intended role | License (per upstream) | Approved version | Hash |
|---|---|---|---|---|
| Microsoft MarkItDown | Broad-format local conversion | MIT | not selected | not recorded |
| Trafilatura | HTML main-content extraction | per upstream | not selected | not recorded |
| Docling | Layout and OCR fallback | MIT | not selected | not recorded |
| PyMuPDF | Optional PDF accelerator | AGPL or commercial | excluded pending legal review | not recorded |
| OCRmyPDF | Isolated OCR | per upstream | excluded from baseline | not recorded |
| Pandoc | Interoperability | GPL | excluded from baseline | not recorded |
