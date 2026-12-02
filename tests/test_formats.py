"""Offline tests: DOCX, PDF, link safety, work limits, malformed inputs."""

import ast  # noqa: F401
import contextlib  # noqa: F401
import hashlib  # noqa: F401
import io  # noqa: F401
import json  # noqa: F401
import os  # noqa: F401
import random  # noqa: F401
import re  # noqa: F401
import shutil  # noqa: F401
import sys  # noqa: F401
import tempfile  # noqa: F401
import time  # noqa: F401
import unittest
import zipfile  # noqa: F401
from pathlib import Path  # noqa: F401

from _helpers import *  # noqa: F401,F403,E402


class TestDocx(unittest.TestCase):
    BODY = (
        para("Quarterly Report", "Title") + para("Overview", "Heading1") + para("Plain ") +
        para(raw='<w:r><w:t xml:space="preserve">Mixed </w:t></w:r><w:r><w:rPr><w:b/></w:rPr><w:t>bold</w:t></w:r>'
                 '<w:r><w:t xml:space="preserve"> and </w:t></w:r><w:r><w:rPr><w:i/></w:rPr><w:t>italic</w:t></w:r>'
                 '<w:r><w:t xml:space="preserve"> and </w:t></w:r><w:r><w:rPr><w:rFonts w:ascii="Courier New"/></w:rPr><w:t>code</w:t></w:r>') +
        para("first", num=(1, 0)) + para("nested", num=(1, 1)) + para("second", num=(1, 0)) +
        para("one", num=(2, 0)) + para("two", num=(2, 0)) +
        para("Details", "MyHead") +
        '<w:tbl><w:tr><w:tc><w:p><w:r><w:t>Name</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>Qty</w:t></w:r></w:p></w:tc></w:tr>'
        '<w:tr><w:tc><w:p><w:r><w:t>bolt</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>3 | 4</w:t></w:r></w:p></w:tc></w:tr></w:tbl>' +
        para(raw='<w:hyperlink r:id="rId1"><w:r><w:t>site</w:t></w:r></w:hyperlink><w:r><w:t xml:space="preserve"> </w:t></w:r>'
                 '<w:hyperlink r:id="rId2"><w:r><w:t>evil</w:t></w:r></w:hyperlink><w:r><w:t xml:space="preserve"> </w:t></w:r>'
                 '<w:hyperlink r:id="rId3"><w:r><w:t>mail</w:t></w:r></w:hyperlink>') +
        para(raw='<w:r><w:t>Kept</w:t></w:r><w:del><w:r><w:delText>REMOVED</w:delText></w:r></w:del>'
                 '<w:ins><w:r><w:t xml:space="preserve"> inserted</w:t></w:r></w:ins>'
                 '<w:r><w:footnoteReference w:id="2"/></w:r>') +
        para(raw='<w:r><w:drawing><wp:inline><wp:docPr id="1" name="p" descr="Architecture diagram"/></wp:inline></w:drawing></w:r>') +
        para("code line 1", mono=True) + para("code line 2", mono=True) + para("a*b and <b>x</b> and `t`")
    )
    FOOT = ('<w:footnotes %s><w:footnote w:type="separator" w:id="0"><w:p/></w:footnote>'
            '<w:footnote w:id="2"><w:p><w:r><w:footnoteRef/></w:r><w:r><w:t>See the appendix.</w:t></w:r></w:p></w:footnote></w:footnotes>' % WNS)

    def make(self, **kw):
        return docx_bytes(self.BODY, **{"word/footnotes.xml": self.FOOT, "word/header1.xml": "<w:hdr %s/>" % WNS, **kw})

    def test_golden_structure(self):
        res = convert(self.make(), "report.docx")
        md = res["markdown"]
        want = ("# Quarterly Report\n\n## Overview\n\nPlain\n\n"
                "Mixed **bold** and *italic* and `code`\n\n"
                "- first\n    - nested\n- second\n\n1. one\n1. two\n\n"
                "### Details\n\n| Name | Qty |\n| --- | --- |\n| bolt | 3 \\| 4 |\n\n"
                "[site](https://example.com/a) evil [mail](mailto:a@example.com)\n\n"
                "Kept inserted[^1]\n\n[Image: Architecture diagram]\n\n"
                "```\ncode line 1\ncode line 2\n```\n\n"
                "a\\*b and \\<b>x\\</b> and \\`t\\`\n\n"
                "## Notes\n\n[^1]: See the appendix.\n")
        self.assertEqual(md, want)
        self.assertEqual(res["kind"], "docx")
        for w in ("UNSAFE_LINK_REMOVED", "IMAGE_PLACEHOLDER", "HEADER_FOOTER_DROPPED"):
            self.assertIn(w, res["warnings"])
        self.assertNotIn("REMOVED", md.replace("UNSAFE_LINK_REMOVED", ""))
        self.assertIn("adapter:builtin-docx", res["decisions"])
        self.assertIsNone(res["ai"])

    def test_idempotent_second_pass(self):
        md = convert(self.make(), "report.docx")["markdown"]
        self.assertEqual(convert(md.encode(), "out.md")["markdown"], normalize.normalize_markdown(md))

    def test_merged_table_becomes_labeled_list(self):
        tbl = ('<w:tbl><w:tr><w:tc><w:tcPr><w:gridSpan w:val="2"/></w:tcPr><w:p><w:r><w:t>Head</w:t></w:r></w:p></w:tc></w:tr>'
               '<w:tr><w:tc><w:p><w:r><w:t>a</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>b</w:t></w:r></w:p></w:tc></w:tr></w:tbl>')
        res = convert(docx_bytes(tbl + para("after")), "t.docx")
        self.assertIn("TABLE_MERGED_CELLS", res["warnings"])
        self.assertIn("TABLE_IRREGULAR", res["warnings"])
        self.assertIn("- Row 1 (Head: a; Column 2: b)", res["markdown"])
        self.assertNotIn("| --- |", res["markdown"])

    def test_vmerge_flagged_even_when_rectangular(self):
        tbl = ('<w:tbl><w:tr><w:tc><w:p><w:r><w:t>A</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>B</w:t></w:r></w:p></w:tc></w:tr>'
               '<w:tr><w:tc><w:tcPr><w:vMerge w:val="restart"/></w:tcPr><w:p><w:r><w:t>x</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>y</w:t></w:r></w:p></w:tc></w:tr></w:tbl>')
        res = convert(docx_bytes(tbl), "t.docx")
        self.assertIn("TABLE_MERGED_CELLS", res["warnings"])
        self.assertIn("- Row 1 (A: x; B: y)", res["markdown"])

    def test_endnotes_and_stable_numbering(self):
        body = (para(raw='<w:r><w:t>A</w:t></w:r><w:r><w:endnoteReference w:id="5"/></w:r><w:r><w:t>B</w:t></w:r>'
                         '<w:r><w:footnoteReference w:id="2"/></w:r><w:r><w:footnoteReference w:id="2"/></w:r>'))
        end = '<w:endnotes %s><w:endnote w:id="5"><w:p><w:r><w:t>end note</w:t></w:r></w:p></w:endnote></w:endnotes>' % WNS
        md = convert(docx_bytes(body, **{"word/footnotes.xml": self.FOOT, "word/endnotes.xml": end}), "n.docx")["markdown"]
        self.assertIn("A[^1]B[^2][^2]", md)
        self.assertIn("[^1]: end note\n\n[^2]: See the appendix.", md)

    def test_unreferenced_note_and_missing_note(self):
        md = convert(docx_bytes(para(raw='<w:r><w:t>x</w:t></w:r><w:r><w:footnoteReference w:id="99"/></w:r>'), **{"word/footnotes.xml": self.FOOT}))["markdown"]
        self.assertEqual(md, "x\n")

    def test_heading_via_outline_level_and_based_on(self):
        body = ('<w:p><w:pPr><w:outlineLvl w:val="2"/></w:pPr><w:r><w:t>Outline</w:t></w:r></w:p>' + para("Based", "MyHead"))
        md = convert(docx_bytes(body), "h.docx")["markdown"]
        self.assertEqual(md, "### Outline\n\n## Based\n")

    def test_sdt_and_tracked_moves(self):
        body = '<w:sdt><w:sdtContent>' + para("inside control") + '</w:sdtContent></w:sdt>' + \
               para(raw='<w:moveFrom><w:r><w:t>gone</w:t></w:r></w:moveFrom><w:moveTo><w:r><w:t>moved</w:t></w:r></w:moveTo>')
        self.assertEqual(convert(docx_bytes(body), "s.docx")["markdown"], "inside control\n\nmoved\n")

    def test_image_extraction_flag_warns(self):
        res = convert(docx_bytes(para("x")), "i.docx", opts={"extract_images": True})
        self.assertIn("IMAGE_EXTRACTION_UNSUPPORTED", res["warnings"])

    def test_zip_bomb_blocked_before_parsing(self):
        bomb = docx_bytes(para("x"), compress=True, **{"word/media/big.bin": b"0" * 20_000_000})
        self.assertEqual(code_of(docx_adapter.convert_docx, bomb, P, {}, Document()), "INPUT_TOO_LARGE")
        self.assertEqual(code_of(convert, bomb, "b.docx"), "INPUT_TOO_LARGE")
        many = docx_bytes(para("x"), **{"p/%d" % i: "x" for i in range(40)})
        small = policy.validate_policy({"max_container_members": 10})
        self.assertEqual(code_of(docx_adapter.convert_docx, many, small, {}, Document()), "INPUT_TOO_LARGE")

    def test_xxe_rejected(self):
        ent = '<?xml version="1.0"?><!' + 'DOCTYPE d [<!' + 'ENTITY x SYSTEM "file:///etc/hosts">]>'
        doc = ent + '<w:document %s><w:body><w:p><w:r><w:t>&x;</w:t></w:r></w:p></w:body></w:document>' % WNS
        data = make_zip({"word/document.xml": doc})
        self.assertEqual(code_of(convert, data, "x.docx"), "INVALID_INPUT")
        bad_part = docx_bytes(para("ok"), **{"word/styles.xml": ent + "<w:styles %s/>" % WNS})
        self.assertEqual(code_of(convert, bad_part, "x.docx"), "INVALID_INPUT")
        utf16 = ent.encode("utf-16") + b""
        self.assertEqual(code_of(convert, make_zip({"word/document.xml": utf16}), "x.docx"), "INVALID_INPUT")

    def test_traversal_member_rejected(self):
        for name in ("../evil.xml", "word/../../evil.xml", "/abs.xml", "C:/evil.xml"):
            data = docx_bytes(para("x"), **{name: "x"})
            self.assertEqual(code_of(docx_adapter.convert_docx, data, P, {}, Document()), "INVALID_INPUT", name)

    def test_corrupt_and_encrypted(self):
        good = docx_bytes(para("x"))
        self.assertEqual(code_of(convert, good[: len(good) // 2], "c.docx"), "UNSUPPORTED_FORMAT")
        self.assertEqual(code_of(convert, b"PK\x03\x04garbage", "c.docx"), "UNSUPPORTED_FORMAT")
        ole = bytes.fromhex("D0CF11E0A1B11AE1") + b"\0" * 32 + "EncryptedPackage".encode("utf-16-le")
        self.assertEqual(code_of(convert, ole, "e.docx"), "ENCRYPTED_INPUT")
        self.assertEqual(code_of(docx_adapter.convert_docx, ole, P, {}, Document()), "ENCRYPTED_INPUT")
        self.assertEqual(code_of(convert, make_zip({"word/document.xml": "<w:document"}), "c.docx"), "INVALID_INPUT")
        self.assertEqual(code_of(convert, make_zip({"word/document.xml": "<w:document %s/>" % WNS}), "c.docx"), "INVALID_INPUT")

    def test_empty_document_fails_the_gate(self):
        self.assertEqual(code_of(convert, docx_bytes(""), "e.docx"), "CONVERSION_LOW_CONFIDENCE")

    def test_unicode_and_misleading_extension(self):
        body = para("caf\u0065\u0301 \u4e2d\u6587 \U0001f600 bell\u202e")
        res = convert(docx_bytes(body), "renamed.txt")
        self.assertEqual(res["kind"], "docx")
        self.assertIn("EXTENSION_MISMATCH", res["warnings"])
        self.assertIn("caf\u00e9 \u4e2d\u6587 \U0001f600 bell", res["markdown"])
        self.assertNotIn("\u202e", res["markdown"])

    def test_huge_document(self):
        body = "".join(para("Paragraph number %d with some words." % i) for i in range(20000))
        res = convert(docx_bytes(body), "big.docx")
        self.assertGreater(len(res["markdown"]), 700000)

    def test_injection_text_is_content(self):
        res = convert(docx_bytes(para(INJECTION)), "i.docx")
        self.assertEqual(res["markdown"], INJECTION + "\n")

    def test_end_to_end_manifest(self):
        old = os.getcwd()
        tmp = tempfile.mkdtemp(prefix="mid-docx-")
        try:
            os.chdir(tmp)
            Path("r.docx").write_bytes(self.make())
            res = cli.run({"input": "r.docx"})
            self.assertEqual(res["status"], "ok", res)
            manifest = json.loads(Path("r.markitdown.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["detected_format"], "docx")
            self.assertIn("adapter:builtin-docx", manifest["decisions"])
            self.assertNotIn("Architecture", Path("r.markitdown.json").read_text(encoding="utf-8"))
            first = Path("r.md").read_bytes()
            Path("p.yaml").write_text("overwrite: replace-with-approval\n")
            cli.run({"input": "r.docx", "policy": "p.yaml", "approve_overwrite": True})
            self.assertEqual(Path("r.md").read_bytes(), first)
        finally:
            os.chdir(old)
            shutil.rmtree(tmp, ignore_errors=True)


class TestPdf(unittest.TestCase):
    def conv(self, pdf, **kw):
        return convert(pdf, kw.pop("name", "d.pdf"), **kw)

    def test_golden_basic(self):
        res = self.conv(make_pdf([(BASIC, "")]))
        self.assertEqual(res["markdown"], "# Quarterly Report\n\nThis is the first paragraph that wraps across two lines.\n\n- first\n- second\n")
        self.assertEqual(res["kind"], "pdf")
        self.assertIn("pdf:pages=1", res["decisions"])
        self.assertIsNone(res["ai"])

    def test_flate_and_ascii_filters(self):
        res = self.conv(make_pdf([(BASIC, "")], filters={0: "flate"}))
        self.assertIn("# Quarterly Report", res["markdown"])
        hexed = b"<" + BASIC.hex().encode() + b">"
        res = self.conv(make_pdf([(hexed, "")], filters={0: "ASCIIHexDecode"}))
        self.assertIn("- first", res["markdown"])
        import base64
        a85 = base64.a85encode(BASIC, adobe=True)
        res = self.conv(make_pdf([(a85, "")], filters={0: "ASCII85Decode"}))
        self.assertIn("- second", res["markdown"])

    def test_text_operators(self):
        content = (b"BT /F1 12 Tf 72 700 Td [(Hel) -20 (lo) -300 (World)] TJ ET\n"
                   b"BT /F1 12 Tf 1 0 0 1 72 650 Tm 12 TL (one) ' (two) ' ET\n"
                   b"BT /F1 12 Tf 72 600 Td 1 2 (spaced) \" ET\n"
                   b"BT /F1 12 Tf 72 560 TD (td line) Tj ET\n"
                   b"q 1 0 0 1 0 -100 cm BT /F1 12 Tf 72 500 Td (moved by cm) Tj ET Q\n")
        md = self.conv(make_pdf([(content, "")]))["markdown"]
        self.assertIn("Hello World", md)
        self.assertIn("one two", md)
        self.assertIn("spaced", md)
        self.assertIn("td line", md)
        self.assertIn("moved by cm", md)

    def test_unicode_and_markdown_escaping(self):
        content = b"BT /F1 12 Tf 72 700 Td (caf\\351 \\200 5 *stars* and <b>tag</b> [x]) Tj ET"
        md = self.conv(make_pdf([(content, "")]))["markdown"]
        self.assertEqual(md, "caf\u00e9 \u20ac 5 \\*stars\\* and \\<b>tag\\</b> \\[x\\]\n")

    def test_to_unicode_cmap_type0(self):
        cmap = (b"/CIDInit /ProcSet findresource begin begincmap 1 begincodespacerange <0000> <FFFF> endcodespacerange\n"
                b"2 beginbfchar <0001> <0048> <0002> <0069> endbfchar\n1 beginbfrange <0003> <0005> <0041> endbfrange endcmap")
        fonts = {
            5: b"<< /Type /Font /Subtype /Type0 /BaseFont /X /Encoding /Identity-H /DescendantFonts [ << /Type /Font /Subtype /CIDFontType2 /DW 600 >> ] /ToUnicode 6 0 R >>",
            6: b"<< /Length %d >>\nstream\n" % len(cmap) + cmap + b"\nendstream",
            "names": "/F3 5 0 R",
        }
        content = b"BT /F3 12 Tf 72 700 Td <000100020003> Tj ET"
        self.assertEqual(self.conv(make_pdf([(content, "")], fonts=fonts))["markdown"], "HiA\n")

    def test_undecodable_font_never_invents_text(self):
        fonts = {5: b"<< /Type /Font /Subtype /Type0 /BaseFont /X /Encoding /Identity-H >>", "names": "/F3 5 0 R"}
        content = b"BT /F3 12 Tf 72 700 Td <00010002> Tj ET"
        self.assertEqual(code_of(self.conv, make_pdf([(content, "")], fonts=fonts)), "CONVERSION_LOW_CONFIDENCE")
        mixed = b"BT /F3 12 Tf 72 700 Td <0001> Tj ET BT /F1 12 Tf 72 680 Td (readable text) Tj ET"
        res = self.conv(make_pdf([(mixed, "")], fonts=fonts))
        self.assertIn("FONT_UNDECODABLE", res["warnings"])
        self.assertEqual(res["markdown"], "readable text\n")

    def test_object_streams(self):
        inner = b"3 0 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
        body = zlib.compress(inner)
        objstm = b"<< /Type /ObjStm /N 1 /First 4 /Length %d /Filter /FlateDecode >>\nstream\n" % len(body) + body + b"\nendstream"
        pdf = make_pdf([(b"BT /F1 12 Tf 72 700 Td (from object stream) Tj ET", "")], extra={7: objstm})
        pdf = pdf.replace(b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>\nendobj\n", b"")
        self.assertNotIn(b"/BaseFont /Helvetica /Enc", pdf.split(b"7 0 obj")[0])
        self.assertEqual(self.conv(pdf)["markdown"], "from object stream\n")

    def test_form_xobject_text(self):
        form = b"BT /F1 12 Tf 10 10 Td (inside form) Tj ET"
        extra = {8: b"<< /Type /XObject /Subtype /Form /BBox [0 0 100 100] /Matrix [1 0 0 1 60 500] /Resources << /Font << /F1 3 0 R >> >> /Length %d >>\nstream\n" % len(form) + form + b"\nendstream"}
        pdf = make_pdf([(b"/Fm1 Do", "/XObject << /Fm1 8 0 R >>")], extra=extra)
        self.assertEqual(self.conv(pdf)["markdown"], "inside form\n")

    def test_heading_levels_and_body(self):
        content = (b"BT /F1 24 Tf 72 740 Td (Top) Tj ET BT /F1 18 Tf 72 700 Td (Second) Tj ET "
                   b"BT /F1 12 Tf 72 670 Td (Body text lives here and is long enough to be the body size.) Tj ET")
        self.assertEqual(self.conv(make_pdf([(content, "")]))["markdown"], "# Top\n\n## Second\n\nBody text lives here and is long enough to be the body size.\n")
        flat = convert(make_pdf([(content, "")]), "d.pdf", opts={"pdf_headings": False})["markdown"]
        self.assertNotIn("#", flat)

    def test_paragraph_breaks_and_hyphenation(self):
        content = (b"BT /F1 12 Tf 72 700 Td (A paragraph that is hyphen-) Tj 0 -14 Td (ated across a line.) Tj 0 -40 Td (Next paragraph.) Tj ET")
        self.assertEqual(self.conv(make_pdf([(content, "")]))["markdown"], "A paragraph that is hyphenated across a line.\n\nNext paragraph.\n")

    def test_repeated_headers_footers_dropped(self):
        pages = []
        for i in range(4):
            body = " ".join("BT /F1 12 Tf 72 %d Td (Line %s of page %d.) Tj ET" % (700 - 20 * k, "abcd"[k] * 3, i) for k in range(4))
            pages.append((("BT /F1 10 Tf 72 770 Td (ACME Confidential) Tj ET %s "
                           "BT /F1 10 Tf 300 30 Td (Page %d) Tj ET" % (body, i + 1)).encode(), ""))
        res = self.conv(make_pdf(pages))
        self.assertIn("HEADER_FOOTER_DROPPED", res["warnings"])
        self.assertNotIn("ACME", res["markdown"])
        self.assertNotIn("Page", res["markdown"])
        for i in range(4):
            self.assertIn("Line ccc of page %d." % i, res["markdown"])
        two = self.conv(make_pdf(pages[:2]))
        self.assertIn("ACME", two["markdown"])

    def test_column_layout_warning(self):
        lines = b"".join(b"BT /F1 10 Tf 72 %d Td (left %d) Tj 300 0 Td (right %d) Tj ET " % (700 - 14 * i, i, i) for i in range(6))
        res = self.conv(make_pdf([(lines, "")]))
        self.assertIn("LAYOUT_COLUMNS_OR_TABLES_UNSUPPORTED", res["warnings"])

    def test_image_only_and_empty_pages(self):
        img = {8: b"<< /Type /XObject /Subtype /Image /Width 1 /Height 1 /ColorSpace /DeviceGray /BitsPerComponent 8 /Length 1 >>\nstream\n\x00\nendstream"}
        pdf = make_pdf([(b"q 100 0 0 100 0 0 cm /Im1 Do Q", "/XObject << /Im1 8 0 R >>")], extra=img)
        self.assertEqual(code_of(self.conv, pdf), "OCR_UNAVAILABLE")
        self.assertEqual(code_of(self.conv, pdf, opts={"ocr": "eng"}), "OCR_UNAVAILABLE")
        self.assertEqual(code_of(self.conv, make_pdf([(b"", "")])), "OCR_UNAVAILABLE")
        half = make_pdf([(b"BT /F1 12 Tf 72 700 Td (only one page has text) Tj ET", ""), (b"", ""), (b"", "")])
        self.assertEqual(code_of(self.conv, half), "OCR_UNAVAILABLE")
        some = make_pdf([(b"BT /F1 12 Tf 72 700 Td (page one text) Tj ET", ""), (b"BT /F1 12 Tf 72 700 Td (page two text) Tj ET", ""), (b"", "")])
        self.assertIn("EMPTY_PAGES", self.conv(some)["warnings"])

    def test_encrypted_markers(self):
        enc = make_pdf([(BASIC, "")], trailer_extra="/Encrypt 9 0 R")
        self.assertEqual(code_of(self.conv, enc), "ENCRYPTED_INPUT")
        buried = make_pdf([(BASIC, "")], trailer_extra="/Encrypt << /Filter /Standard >>")
        self.assertEqual(code_of(pdf_adapter.convert_pdf, buried, P, {}, Document()), "ENCRYPTED_INPUT")
        wedged = buried.replace(b"%%EOF", b"%%EOF\n" + b"x" * 20000)
        self.assertEqual(code_of(pdf_adapter.convert_pdf, wedged, P, {}, Document()), "ENCRYPTED_INPUT")

    def test_unsupported_filter_and_corrupt_stream(self):
        res_code = code_of(self.conv, make_pdf([(BASIC, "")], filters={0: "LZWDecode"}))
        self.assertEqual(res_code, "CONVERSION_LOW_CONFIDENCE")
        self.assertEqual(code_of(self.conv, make_pdf([(b"not zlib data at all", "")], filters={0: "flate"})), "OCR_UNAVAILABLE")
        pdf = make_pdf([(BASIC, "")], filters={0: "flate"})
        broken = pdf.replace(b"endstream", b"endstream", 1)
        self.assertIn(b"FlateDecode", broken)

    def test_flate_bomb_capped(self):
        bomb = zlib.compress(b"\x00" * (70 * 1024 * 1024), 9)
        pdf = make_pdf([(b"x", "")])
        pdf = pdf.replace(b"stream\nx\nendstream", b"stream\n" + bomb + b"\nendstream").replace(b"/Length 1 >>", b"/Length %d /Filter /FlateDecode >>" % len(bomb))
        self.assertEqual(code_of(self.conv, pdf), "INPUT_TOO_LARGE")

    def test_page_limit_and_many_pages(self):
        pages = [(("BT /F1 12 Tf 72 700 Td (page %d body text) Tj ET" % i).encode(), "") for i in range(150)]
        pdf = make_pdf(pages)
        self.assertEqual(code_of(self.conv, pdf, pol=policy.validate_policy({"max_pages": 100})), "INPUT_TOO_LARGE")
        res = self.conv(pdf)
        self.assertIn("page 149 body text", res["markdown"])

    def test_corrupt_inputs(self):
        self.assertEqual(code_of(self.conv, b"%PDF-1.4\n garbage with no objects"), "INVALID_INPUT")
        self.assertEqual(code_of(self.conv, b""), "INVALID_INPUT")
        self.assertEqual(code_of(self.conv, make_pdf([(BASIC, "")])[:90]), "INVALID_INPUT")
        self.assertEqual(code_of(pdf_adapter.convert_pdf, b"not a pdf", P, {}, Document()), "UNSUPPORTED_FORMAT")

    def test_misleading_extension_and_idempotent(self):
        res = self.conv(make_pdf([(BASIC, "")]), name="notes.txt")
        self.assertEqual(res["kind"], "pdf")
        self.assertIn("EXTENSION_MISMATCH", res["warnings"])
        again = convert(res["markdown"].encode(), "o.md")
        self.assertEqual(again["markdown"], res["markdown"])

    def test_injection_stays_content(self):
        content = b"BT /F1 12 Tf 72 700 Td (" + INJECTION.encode() + b") Tj ET"
        res = self.conv(make_pdf([(content, "")]))
        self.assertEqual(res["markdown"], INJECTION + "\n")
        self.assertIsNone(res["ai"])

    def test_cmap_and_lexer_units(self):
        mapping, width = pdf_adapter.parse_cmap(b"begincodespacerange <00> <FF> endcodespacerange beginbfrange <61> <63> [<0058> <0059> <005A>] endbfrange")
        self.assertEqual((mapping, width), ({0x61: "X", 0x62: "Y", 0x63: "Z"}, 1))
        lex = pdf_adapter._Lexer(b"<< /A 1 /B [1 2 3 0 R] /C (a\\(b\\)\\101) /D <4142> /E /N#41me /F 1.5 /G true >>")
        d = lex.read()
        self.assertEqual((d["A"], d["C"], d["D"], d["E"], d["F"], d["G"]), (1, b"a(b)A", b"AB", "NAme", 1.5, True))
        self.assertEqual(d["B"][2].num, 3)

    def test_deep_nesting_does_not_crash(self):
        pdf = make_pdf([(BASIC, "")]) + b"\n99 0 obj\n" + b"[" * 5000 + b"\nendobj\n"
        self.assertIn("Quarterly", self.conv(pdf)["markdown"])

    def test_end_to_end_run_and_manifest(self):
        old = os.getcwd()
        tmp = tempfile.mkdtemp(prefix="mid-pdf-")
        try:
            os.chdir(tmp)
            Path("r.pdf").write_bytes(make_pdf([(BASIC, "")]))
            res = cli.run({"input": "r.pdf"})
            self.assertEqual(res["status"], "ok", res)
            manifest = json.loads(Path("r.markitdown.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["detected_format"], "pdf")
            self.assertFalse(manifest["network_used"])
            self.assertNotIn("Quarterly", Path("r.markitdown.json").read_text(encoding="utf-8"))
            Path("s.pdf").write_bytes(make_pdf([(b"", "")]))
            self.assertEqual(cli.run({"input": "s.pdf"})["code"], "OCR_UNAVAILABLE")
            self.assertFalse(Path("s.md").exists())
        finally:
            os.chdir(old)
            shutil.rmtree(tmp, ignore_errors=True)


class TestLinkSafety(unittest.TestCase):
    def clean(self, src, expect_gone=JS):
        out = md_out("# T\n\n" + src + "\n")
        self.assertEqual(normalize.count_blocked(out), 0, out)
        if expect_gone:
            self.assertNotIn(expect_gone, out.replace("\\" + expect_gone, ""), out)
        return out

    def test_probe_forms_in_markdown(self):
        forms = [
            "[x](%salert(1))" % JS, "[x](%salert((1)))" % JS, "[x](<%salert(1)>)" % JS, "<%salert(1)>" % JS,
            "[x][r]\n\n[r]: %salert(1)" % JS, "[x][r]\n\n[r]:\n    %salert(1)" % JS, "> [r]: %sx\n\n[a][r]" % JS,
            "- [r]: %sx" % JS, "1. > [r]: %sx" % JS, "[a\nb](%sx)" % JS, "[a](\n  %sx)" % JS, "> [a](\n> %sx)" % JS,
            "[a [b](%sx) c](https://ok.example)" % JS, "[[a](https://ok.example)](%sx)" % JS,
            "[a](&#106;avascript:x)", "[a](java&Tab;script:x)", "[a](javascript&colon;x)", "[a](jav&#x61;script:x)",
            "[a](  %sx  )" % JS, '[a](%sx "title")' % JS, "![a](%sx)" % JS, "[a](java\\script:x)",
            "[a](https://ok.example)[b](%sx)" % JS, "[a]( <%sx> 'title')" % JS,
        ]
        for f in forms:
            out = md_out("# T\n\n" + f + "\n")
            self.assertEqual(normalize.count_blocked(out), 0, (f, out))
            self.assertNotIn(JS, out, (f, out))

    def test_raw_html_removed_from_markdown(self):
        src = ('# T\n\n<img src=x onerror=alert(1)>text\n\n<a href="%sx" onclick="y()">link</a>\n\n<form action="/x"><button>b</button></form>\n\n'
               '<div\nonmouseover="z()">multi</div>\n\n<iframe src="//e.example"></iframe>\n') % JS
        out = md_out(src)
        for bad in ("<img", "onerror", "onclick", "<a ", "<form", "onmouseover", "<div", "<iframe", JS):
            self.assertNotIn(bad, out)
        for kept in ("text", "link", "multi"):
            self.assertIn(kept, out)
        self.assertEqual(normalize.count_blocked(out), 0)

    def test_tag_separators_slash_formfeed_vtab(self):
        forms = ["<img/src=x onerror=y>", "<img\fsrc=x onerror=y>", "<img\vsrc=x onerror=y>", "<svg/onload=y>", "<a/href=x>t</a>",
                 "<IMG/SRC=x ONERROR=y/>", "<br/>"]
        for f in forms:
            out = md_out("# T\n\nbefore " + f + " after\n")
            for bad in ("<img", "<IMG", "<svg", "<a/", "<br", "onerror", "onload"):
                self.assertNotIn(bad, out, (f, out))
            self.assertIn("before", out)
            self.assertEqual(normalize.count_blocked(out), 0, (f, out))
            self.assertGreater(normalize.count_blocked("x " + f + " y"), 0, f)

    def test_nul_separator_removed_directly(self):
        out = normalize.sanitize_markdown_source("a <img\x00src=x onerror=y> b")
        self.assertNotIn("onerror", out)

    def test_legit_markdown_preserved(self):
        src = "# T\n\nSee <https://example.com/a> and [x](https://e.com \"t\") and a < b > c.\n\n[^1]: Note: kept text\n\n`[a](%sx)` stays\n\n```\n[b](%sy)\n<i>raw</i>\n```\n" % (JS, JS)
        out = md_out(src)
        self.assertIn("<https://example.com/a>", out)
        self.assertIn('[x](https://e.com "t")', out)
        self.assertIn("a < b > c", out)
        self.assertIn("[^1]: Note: kept text", out)
        self.assertIn("`[a](%sx)`" % JS, out)
        self.assertIn("[b](%sy)\n<i>raw</i>" % JS, out)
        self.assertEqual(normalize.count_blocked(out), 0)

    def test_escaped_brackets_are_not_links(self):
        out = md_out("# T\n\n\\[a](%sx) and \\\\[b](%sy)\n" % (JS, JS))
        self.assertIn("\\[a](%sx)" % JS, out)
        self.assertNotIn("[b](", out)

    def test_generated_text_is_escaped(self):
        inj = '<img src=x onerror=alert(1)> and <%sx> and [a](%sy)\n\n[1]: %sz' % (JS, JS, JS)
        for src, name in (("Note: " + inj, "a.txt"), ('{"k": %s}' % json.dumps(inj), "a.json"), ("<r><a>%s</a></r>" % inj.replace("<", "&lt;").replace("&lt;img", "&lt;img"), "a.xml"),
                          ("<main><p>%s and a long enough paragraph of padding words for the threshold of main content.</p></main>" % inj.replace("<", "&lt;"), "a.html"),
                          ("h1,h2\n%s,x\n" % inj.replace(",", ";").replace("\n", " "), "a.csv")):
            out = md_out(src, name)
            self.assertEqual(normalize.count_blocked(out), 0, (name, out))
            self.assertNotIn("\n<img", "\n" + out)
            self.assertIn("\\<img", out, name)
            self.assertIn("\\[a\\]", out, name)

    def test_html_escaped_entities_stay_text(self):
        out = md_out("<main><p>&lt;img src=x onerror=alert(1)&gt; with enough words to pass the content threshold limit here.</p></main>", "a.html")
        self.assertIn("\\<img", out)
        self.assertEqual(normalize.count_blocked(out), 0)

    def test_json_newline_cannot_start_a_heading(self):
        out = md_out(json.dumps("first\n# injected\n- item"), "a.json")
        self.assertNotIn("\n#", "\n" + out)

    def test_link_target_cannot_break_out(self):
        body = para(raw='<w:hyperlink r:id="rId1"><w:r><w:t>t</w:t></w:r></w:hyperlink>')
        rels = ('<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                '<Relationship Id="rId1" Type="x" Target="https://ok.example/)[x](%sy)" TargetMode="External"/></Relationships>' % JS)
        out = md_out_bytes(docx_bytes(body, **{"word/_rels/document.xml.rels": rels}), "a.docx")
        self.assertEqual(normalize.count_blocked(out), 0, out)
        self.assertIn("%29%5Bx%5D%28", out)

    def test_lint_and_repair_fail_closed(self):
        for bad in ("[a](%sx)\n" % JS, "<b>x</b>\n", "<%sx>\n" % JS, "[r]: %sx\n" % JS, "![i](%sx)\n" % JS):
            self.assertIn("UNSAFE_LINK", quality.lint_markdown(bad, 1000), bad)
        self.assertEqual(quality.lint_markdown("```\n<b>x</b> [a](%sx)\n```\n" % JS, 1000), [])
        sig = quality.compute_signals("[a](%sx)\n" % JS)
        self.assertEqual(sig["invalid_links"], 1)
        section = "| A | B |\n| --- | --- |\n| 1 | 2 | 3 |"
        for evil in ("| A | B |  |\n| --- | --- | --- |\n| 1 | 2 | 3 |\n\n[1]: %sx" % JS, "| A | B |  |\n| --- | --- | --- |\n| 1 | 2 | <img src=x onerror=y> |"):
            self.assertEqual(code_of(repair.validate_result, section, repair.RepairResult(evil)), "AI_OUTPUT_REJECTED")

    def test_seeded_fuzz_no_blocked_scheme_in_link_position(self):
        rng = random.Random(20261128)
        pieces = ["[", "]", "(", ")", "!", "<", ">", "\n", "> ", " ", "  ", "- ", "1. ", '"', "'", "x", "text", JS + "x", "vb" + "script:y", "da" + "ta:text/html,z",
                  "https://ok.example/p", "&#106;avascript:", "java&Tab;script:", "&colon;", "[x]:", "]:", "](", "[^1]", "mailto:a@b.example", "%6Aavascript:"]
        for _ in range(3000):
            src = "".join(rng.choice(pieces) for _ in range(rng.randint(1, 40)))
            out = normalize.sanitize_markdown_source(src, allow_http=True)
            self.assertEqual(normalize.count_blocked(out), 0, (src, out))
            self.assertEqual(normalize.sanitize_markdown_source(out, allow_http=True), out, (src, out))
            self.assert_no_blocked_in_link_position(out, src)

    def test_seeded_fuzz_with_escapes_and_code(self):
        rng = random.Random(77)
        pieces = ["[", "]", "(", ")", "\\", "`", "``", "<", ">", "\n", "\n\n", "> ", "![", JS + "x", "x", "](", "]:", "<a ", "href=", "```\n"]
        for _ in range(3000):
            src = "".join(rng.choice(pieces) for _ in range(rng.randint(1, 40)))
            out = normalize.sanitize_markdown_source(src, allow_http=True)
            self.assertEqual(normalize.count_blocked(out), 0, (src, out))
            self.assertEqual(normalize.sanitize_markdown_source(out, allow_http=True), out, (src, out))

    def assert_no_blocked_in_link_position(self, out, src):
        """Independent oracle: inspect every link, autolink and definition shape by plain string search."""
        matched, stack = set(), []
        for pos, ch in enumerate(out):
            if ch == "[":
                stack.append(pos)
            elif ch == "]" and stack:
                stack.pop()
                matched.add(pos)
        for m in re.finditer(r"\]\(\s*((?:[^\s()<>]|\([^\s()]*\))+)\s*(?:\"[^\"\n]*\"|'[^'\n]*')?\s*\)", out):
            if m.start() in matched:
                self.assertIsNotNone(normalize.safe_url(self.decode(m.group(1)), allow_http=True), (src, out))
        for m in re.finditer(r"\]\(\s*<([^<>\n]*)>\s*(?:\"[^\"\n]*\"|'[^'\n]*')?\s*\)", out):
            if m.start() in matched:
                self.assertIsNotNone(normalize.safe_url(self.decode(m.group(1)), allow_http=True), (src, out))
        for m in re.finditer(r"<([A-Za-z][A-Za-z0-9+.-]*:[^\s<>]*)>", out):
            self.assertIsNotNone(normalize.safe_url(self.decode(m.group(1)), allow_http=True), (src, out))
        for m in re.finditer(r"(?m)^[ >\-0-9.]*\[(?!\^)[^\]\n]*\]:\s*<?(\S*)", out):
            if m.group(1):
                self.assertIsNotNone(normalize.safe_url(self.decode(m.group(1)), allow_http=True), (src, out))

    @staticmethod
    def decode(s):
        import html as stdhtml
        return stdhtml.unescape(re.sub(r"\\([!-/:-@\[-`{-~])", r"\1", s))

    def test_adversarial_inputs_stay_fast(self):
        import time
        cases = ["[" * 200000, "[a](" * 40000, "`" * 200000, "<" * 200000, "<a " * 60000, "]:\n" * 60000, "\\" * 200000 + "<",
                 "[" * 30 + "x" + "](" + JS + "y)" + ")" * 30, "(" * 100000, "![" * 80000, "<a" + " b" * 100000]
        for src in cases:
            t0 = time.monotonic()
            try:
                normalize.sanitize_markdown_source(src, allow_http=True)
                normalize.count_blocked(src)
            except MarkItDownError:
                pass
            self.assertLess(time.monotonic() - t0, 15, src[:20])


class TestWorkLimits(unittest.TestCase):
    def test_budget_units_and_clock(self):
        from mark_it_down import limits
        b = limits.WorkBudget(10, 100)
        for _ in range(10):
            b.tick()
        self.assertEqual(code_of(b.tick), "INPUT_TOO_LARGE")
        timed = limits.WorkBudget(10 ** 9, 1)
        real = limits.time.monotonic
        limits.time.monotonic = lambda: real() + 3600
        try:
            self.assertEqual(code_of(timed.check), "INPUT_TOO_LARGE")
            self.assertEqual(code_of(lambda: [timed.tick() for _ in range(300)]), "INPUT_TOO_LARGE")
        finally:
            limits.time.monotonic = real

    def test_policy_keys_validated(self):
        self.assertEqual(P["max_work_units"], 5000000)
        self.assertEqual(P["max_seconds"], 60)
        for bad in ({"max_work_units": 0}, {"max_seconds": 0}, {"max_work_units": 10 ** 9}, {"max_seconds": 100000}):
            self.assertEqual(code_of(policy.validate_policy, bad), "INVALID_INPUT", bad)

    def test_pdf_shared_content_stream_across_pages(self):
        heavy = b"BT /F1 10 Tf " + b"0 -1 Td (x) Tj " * 3000 + b"ET"
        pdf = make_pdf([(heavy, "")] * 200)
        tight = policy.validate_policy({"max_work_units": 200000})
        t0 = time.monotonic()
        self.assertEqual(code_of(convert, pdf, "d.pdf", pol=tight), "INPUT_TOO_LARGE")
        self.assertLess(time.monotonic() - t0, 30)

    def test_docx_xml_json_html_txt_budgets(self):
        tight = policy.validate_policy({"max_work_units": 500})
        self.assertEqual(code_of(convert, docx_bytes("".join(para("p%d" % i) for i in range(3000))), "a.docx", pol=tight), "INPUT_TOO_LARGE")
        self.assertEqual(code_of(convert, ("<r>" + "<a>x</a>" * 3000 + "</r>").encode(), "a.xml", pol=tight), "INPUT_TOO_LARGE")
        self.assertEqual(code_of(convert, json.dumps({"k%d" % i: {"a": i} for i in range(3000)}).encode(), "a.json", pol=tight), "INPUT_TOO_LARGE")
        self.assertEqual(code_of(convert, ("<main>" + "<p>word</p>" * 3000 + "</main>").encode(), "a.html", pol=tight), "INPUT_TOO_LARGE")
        self.assertEqual(code_of(convert, ("line\n" * 3000).encode(), "a.txt", pol=tight), "INPUT_TOO_LARGE")
        self.assertEqual(code_of(convert, ("[a](https://ok.example)\n\n" * 3000).encode(), "a.md", pol=tight), "INPUT_TOO_LARGE")

    def test_cmap_is_linear_and_capped(self):
        import time
        t0 = time.monotonic()
        pdf_adapter.parse_cmap(b"beginbfchar " * 8000)
        pdf_adapter.parse_cmap(b"beginbfrange <0001> <0002> [ " * 3000 + b"endbfrange")
        pdf_adapter.parse_cmap(b"begincodespacerange " * 3000)
        self.assertLess(time.monotonic() - t0, 3)
        self.assertEqual(code_of(pdf_adapter.parse_cmap, b"beginbfchar <0001> <0041> endbfchar\n" * 5000), "INPUT_TOO_LARGE")
        self.assertEqual(code_of(pdf_adapter.parse_cmap, b"x" * (3 * 1024 * 1024)), "INPUT_TOO_LARGE")
        big = b"beginbfrange <0000> <FFFF> <0041> <0000> <FFFF> <0041> endbfrange"
        self.assertEqual(code_of(pdf_adapter.parse_cmap, big), "INPUT_TOO_LARGE")
        mapping, _ = pdf_adapter.parse_cmap(b"beginbfchar <01> <0041> endbfchar beginbfrange <10> <12> <0061> endbfrange")
        self.assertEqual(mapping, {1: "A", 0x10: "a", 0x11: "b", 0x12: "c"})

    def test_cmap_stream_inside_pdf_fails_with_stable_code(self):
        cmap = zlib.compress(b"beginbfchar <0001> <0041> endbfchar\n" * 5000)
        fonts = {5: b"<< /Type /Font /Subtype /Type0 /BaseFont /X /Encoding /Identity-H /DescendantFonts [ << /DW 600 >> ] /ToUnicode 6 0 R >>",
                 6: b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(cmap) + cmap + b"\nendstream", "names": "/F3 5 0 R"}
        pdf = make_pdf([(b"BT /F3 12 Tf 72 700 Td <0001> Tj ET", "")], fonts=fonts)
        t0 = time.monotonic()
        self.assertEqual(code_of(convert, pdf, "d.pdf"), "INPUT_TOO_LARGE")
        self.assertLess(time.monotonic() - t0, 10)

    def test_ascii85_expansion_checked_before_decode(self):
        z = b"z" * (17 * 1024 * 1024)
        pdf = make_pdf([(z, "")], filters={0: "ASCII85Decode"})
        t0 = time.monotonic()
        self.assertEqual(code_of(convert, pdf, "d.pdf"), "INPUT_TOO_LARGE")
        self.assertLess(time.monotonic() - t0, 15)


class TestMalformedInputsAreStable(Workdir):
    def test_docx_odd_digits_do_not_crash(self):
        sup = "\u00b2"
        body = ('<w:p><w:pPr><w:outlineLvl w:val="%s"/></w:pPr><w:r><w:t>a</w:t></w:r></w:p>'
                '<w:p><w:pPr><w:numPr><w:ilvl w:val="%s"/><w:numId w:val="1"/></w:numPr></w:pPr><w:r><w:t>b</w:t></w:r></w:p>' % (sup, sup))
        styles = ('<w:styles %s><w:style w:styleId="S"><w:name w:val="s"/><w:pPr><w:outlineLvl w:val="%s"/></w:pPr></w:style></w:styles>' % (WNS, sup))
        res = convert(docx_bytes(body, **{"word/styles.xml": styles}), "a.docx")
        self.assertIn("a", res["markdown"])
        self.assertIn("- b", res["markdown"])

    def test_deeply_nested_tracked_changes(self):
        deep = "<w:ins>" * 5000 + '<w:r><w:t>x</w:t></w:r>' + "</w:ins>" * 5000
        data = docx_bytes('<w:p>%s</w:p>' % deep)
        self.assertEqual(code_of(convert, data, "a.docx"), "INVALID_INPUT")
        self.put("d.docx", data)
        self.assertEqual(cli.run({"input": "d.docx"})["code"], "INVALID_INPUT")
        wrapped = docx_bytes("<w:sdt><w:sdtContent>" * 3000 + para("x") + "</w:sdtContent></w:sdt>" * 3000)
        self.assertEqual(code_of(convert, wrapped, "a.docx"), "INVALID_INPUT")

    def test_pdf_huge_numbers(self):
        big = "9" * 600
        content = ("BT /F1 1e999 Tf %s 0 Td (x) Tj ET BT /F1 12 Tf 1 0 0 1 %s %s Tm (y) Tj ET BT /F1 %s Tf 10 10 Td (z) Tj ET "
                   "BT /F1 12 Tf 72 700 Td (kept text) Tj ET" % (big, big, big, big)).encode()
        self.put("n.pdf", make_pdf([(content, "")]))
        res = cli.run({"input": "n.pdf"})
        self.assertNotEqual(res.get("code"), "INTERNAL_ERROR", res)
        inf = make_pdf([(b"BT /F1 12 Tf 72 700 Td (visible) Tj ET q 1e308 0 0 1e308 0 0 cm BT /F1 12 Tf 1 1 Td (far) Tj ET Q", "")])
        self.put("i.pdf", inf)
        self.assertNotEqual(cli.run({"input": "i.pdf"}).get("code"), "INTERNAL_ERROR")

    def test_non_utf8_policy_file(self):
        self.put("a.txt", "hello world\n")
        self.put("bad.yaml", b"overwrite: \xff\xfe\x00never\n")
        self.assertEqual(cli.run({"input": "a.txt", "policy": "bad.yaml"})["code"], "INVALID_INPUT")

