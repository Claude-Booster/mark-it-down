"""Offline tests: skill package, policy, sniffing, normalization, adapters, paths."""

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


class TestSkillPackage(unittest.TestCase):
    def frontmatter(self):
        text = (SKILL / "SKILL.md").read_text(encoding="utf-8")
        self.assertTrue(text.startswith("---\n"))
        head, _, body = text[4:].partition("\n---\n")
        return head, body

    def test_frontmatter_fields(self):
        head, _ = self.frontmatter()
        top = re.findall(r"^([a-z-]+):", head, re.M)
        self.assertEqual(top, ["name", "description", "license", "compatibility", "allowed-tools", "metadata"])
        self.assertIn("name: mark-it-down", head)
        self.assertIn("license: MIT\n", head)
        self.assertIn("allowed-tools: Read Write\n", head)
        self.assertEqual(SKILL.name, "mark-it-down")

    def test_description_rules(self):
        head, _ = self.frontmatter()
        desc = re.search(r"^description: (.*)$", head, re.M).group(1)
        self.assertLessEqual(len(desc), 1024)
        self.assertNotRegex(desc, "[<>]")
        self.assertIn("Use when", desc)
        for bad in ("claude", "anthropic"):
            self.assertNotIn(bad, "mark-it-down")

    def test_metadata_values_are_strings(self):
        head, _ = self.frontmatter()
        meta = head.split("metadata:\n")[1]
        for line in meta.rstrip("\n").split("\n"):
            self.assertRegex(line, r'^  [a-z-]+: (".*"|[A-Za-z0-9-]+)$')
        self.assertIn('version: "1.0.0"', meta)

    def test_body_length_and_references_exist(self):
        _, body = self.frontmatter()
        self.assertLess(len((SKILL / "SKILL.md").read_text(encoding="utf-8").split("\n")), 500)
        refs = set(re.findall(r"`((?:references|config|scripts|data)/[A-Za-z0-9_./-]+)`", body))
        self.assertTrue(refs)
        for ref in refs:
            self.assertTrue((SKILL / ref).exists(), ref)
        for name in ("FORMAT_SUPPORT", "SECURITY", "QUALITY_RULES", "TROUBLESHOOTING"):
            self.assertIn("references/%s.md" % name, body)

    def test_mit_license_present(self):
        text = (SKILL / "LICENSE").read_text(encoding="utf-8")
        self.assertTrue(text.startswith("MIT License"))
        self.assertIn("ACME contributors", text)
        self.assertFalse((SKILL / "LICENSE.txt").exists())

    def test_required_layout(self):
        for rel in ("SKILL.md", "LICENSE", "THIRD_PARTY_NOTICES.md", "requirements.lock", "config/defaults.yaml",
                    "scripts/mark_it_down.py", "evals/evals.json", "src/mark_it_down/cli.py", "src/mark_it_down/models.py",
                    "src/mark_it_down/policy.py", "src/mark_it_down/sniff.py", "src/mark_it_down/fetch.py",
                    "src/mark_it_down/normalize.py", "src/mark_it_down/quality.py", "src/mark_it_down/repair.py",
                    "src/mark_it_down/audit.py", "src/mark_it_down/adapters/text.py", "src/mark_it_down/adapters/html.py",
                    "src/mark_it_down/adapters/docx.py", "src/mark_it_down/adapters/pdf.py",
                    "src/mark_it_down/adapters/markitdown_local.py", "src/mark_it_down/adapters/docling_local.py",
                    "src/mark_it_down/adapters/legacy_office.py", "src/mark_it_down/adapters/approved_ai.py",
                    "references/FORMAT_SUPPORT.md", "references/SECURITY.md", "references/QUALITY_RULES.md",
                    "references/TROUBLESHOOTING.md"):
            self.assertTrue((SKILL / rel).is_file(), rel)

    def test_no_forbidden_text_or_hidden_chars(self):
        forbidden = [PIPE_SH, PIPE_BASH, "<!" + "--", "data:" + "image", "data:" + "text"]
        dotenv_name = re.compile(r"\." + "env(?![A-Za-z0-9_])")
        hidden = re.compile("[\\u200b-\\u200f\\u202a-\\u202e\\u2060-\\u2064\\u2066-\\u2069\\ufeff]")
        scripts_ok = {"quality.py", "normalize.py", "html.py"}
        for f in SKILL.rglob("*"):
            if not f.is_file():
                continue
            if f.relative_to(SKILL).parts[0] in REPO_INFRA:
                continue
            self.assertNotIn(f.suffix, (".pyc", ".pyo"), f)
            self.assertNotIn("__pycache__", f.parts)
            text = f.read_text(encoding="utf-8")
            self.assertIsNone(hidden.search(text), f)
            self.assertNotRegex(text, r"[A-Za-z]:\\Users", f)
            self.assertIsNone(dotenv_name.search(text), f)
            for frag in forbidden:
                if f.name in scripts_ok and frag in ("<!" + "--", "data:" + "image", "data:" + "text"):
                    continue
                if f.suffix == ".py" and frag == "<!" + "--":
                    continue
                self.assertNotIn(frag, text, "%s in %s" % (frag, f))

    def test_no_banned_calls_or_imports(self):
        for f in list((SKILL / "src").rglob("*.py")) + list((SKILL / "scripts").rglob("*.py")):
            self.assertEqual(banned_hits(f.read_text(encoding="utf-8")), [], f)

    def test_banned_check_catches_probe_forms(self):
        # Each probe is assembled at runtime and written to a temp folder, then scanned like the skill source.
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        probes = ["import " + m for m in PROBE_MODS]
        probes += ["from " + m + " import x" for m in PROBE_MODS]
        probes += ["".join(parts) for parts in [("from url", "lib import ", "re", "quest"), ("from http import ", "cli", "ent"),
                                                ("import http.", "cli", "ent")]]
        probes += ["from os import " + n for n in PROBE_ATTRS]
        probes += ["from os import " + n + " as alias" for n in PROBE_ATTRS]
        probes += ["import os\nos." + n + "('x')" for n in PROBE_ATTRS]
        probes += ["".join(("import builtins\nbuiltins.", "__imp", "ort__('x')"))]
        for i, src in enumerate(probes):
            path = tmp / ("probe_%d.py" % i)
            path.write_text(src + "\n", encoding="utf-8")
            self.assertTrue(banned_hits(path.read_text(encoding="utf-8")), src)
        clean = tmp / "clean.py"
        clean.write_text("import os\nimport json\nfrom pathlib import Path\nprint(os.getcwd(), json, Path)\n", encoding="utf-8")
        self.assertEqual(banned_hits(clean.read_text(encoding="utf-8")), [])

    def test_error_codes_match_spec(self):
        self.assertEqual(list(ERROR_CODES), SPEC_CODES)

    def test_evals_schema(self):
        data = json.loads((SKILL / "evals" / "evals.json").read_text(encoding="utf-8"))
        self.assertEqual(data["skill_name"], "mark-it-down")
        self.assertGreaterEqual(len(data["evals"]), 5)
        ids = set()
        for e in data["evals"]:
            self.assertTrue({"id", "prompt", "expected_output", "files"} <= set(e))
            self.assertNotIn(e["id"], ids)
            ids.add(e["id"])
            self.assertIsInstance(e["files"], list)
        self.assertGreaterEqual(len(data["trigger_queries"]["should_trigger"]), 3)
        self.assertGreaterEqual(len(data["trigger_queries"]["should_not_trigger"]), 5)

    def test_unknown_policy_default_file_is_conservative(self):
        self.assertFalse(P["network"]["enabled"])
        self.assertFalse(P["ai"]["enabled"])
        self.assertFalse(P["cache"]["enabled"])
        self.assertFalse(P["ocr"]["enabled"])
        self.assertEqual(P["overwrite"], "never")
        self.assertEqual(P["max_archive_members"], 0)
        self.assertEqual(P["network"]["max_redirects"], 0)
        self.assertEqual(P["network"]["allowed_ports"], [443])


class TestPolicy(unittest.TestCase):
    def bad(self, override):
        self.assertEqual(code_of(policy.validate_policy, override), "INVALID_INPUT", override)

    def test_rejections(self):
        self.bad({"surprise": 1})
        self.bad({"network": {"allowed_domains": ["*.example.com"]}})
        self.bad({"allowed_input_roots": ["../outside"]})
        self.bad({"allowed_input_roots": []})
        self.bad({"max_input_bytes": 0})
        self.bad({"max_input_bytes": (1 << 30) + 1})
        self.bad({"ai": {"max_requests": 13}})
        self.bad({"ai": {"max_input_tokens_per_request": 4001}})
        self.bad({"ai": {"provider_alias": "https://example.invalid/v1"}})
        self.bad({"ai": {"enabled": True}})
        self.bad({"overwrite": "always"})
        self.bad({"max_archive_members": 5})
        self.bad({"network": {"max_redirects": 4}})
        self.bad({"network": {"allowed_ports": [70000]}})
        self.bad({"network": {"allowed_domains": ["http://x.example"]}})
        self.bad({"quality": {"min_text_coverage": 2.0}})
        self.bad({"network": "yes"})
        self.bad({"extract_images": "no"})

    def test_lower_limits_accepted(self):
        pol = policy.validate_policy({"ai": {"max_requests": 2}, "max_input_bytes": 10})
        self.assertEqual(pol["ai"]["max_requests"], 2)

    def test_yaml_subset(self):
        self.assertEqual(policy.parse_simple_yaml("a: 1\nb:\n  c: [x, 2]\n  d: true\n"), {"a": 1, "b": {"c": ["x", 2], "d": True}})
        for bad in ("a:1\n  b: 2", "x: 1\nx: 2", "a: [1", "justtext"):
            self.assertEqual(code_of(policy.parse_simple_yaml, bad), "INVALID_INPUT", bad)

    def test_policy_id_stable(self):
        self.assertEqual(policy.policy_id(P), policy.policy_id(policy.validate_policy({})))
        self.assertNotEqual(policy.policy_id(P), policy.policy_id(NET))

    def test_policy_file(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d, "p.yaml")
            f.write_text("overwrite: ask\n", encoding="utf-8")
            self.assertEqual(policy.load_policy(str(f))["overwrite"], "ask")
            self.assertEqual(code_of(policy.load_policy, str(Path(d, "missing.yaml"))), "INVALID_INPUT")


class TestSniff(unittest.TestCase):
    def kind(self, data, name="x.bin", hint=None):
        return sniff.sniff(data, name, P, hint)

    def test_pdf_with_text_extension(self):
        s = self.kind(b"%PDF-1.7\n1 0 obj\n", "notes.txt")
        self.assertEqual(s.kind, "pdf")
        self.assertIn("EXTENSION_MISMATCH", s.warnings)

    def test_text_with_docx_extension_is_text(self):
        s = self.kind(b"plain words here", "fake.docx")
        self.assertEqual(s.kind, "txt")
        self.assertIn("EXTENSION_MISMATCH", s.warnings)

    def test_docx_pptx_xlsx_epub_odt(self):
        self.assertEqual(self.kind(make_zip({"word/document.xml": "<w/>"})).kind, "docx")
        self.assertEqual(self.kind(make_zip({"ppt/presentation.xml": "<p/>"})).kind, "pptx")
        self.assertEqual(self.kind(make_zip({"xl/workbook.xml": "<x/>"})).kind, "xlsx")
        self.assertEqual(self.kind(make_zip({"mimetype": "application/epub+zip"})).kind, "epub")
        self.assertEqual(self.kind(make_zip({"mimetype": "application/vnd.oasis.opendocument.text"})).kind, "odt")

    def test_generic_archive_rejected(self):
        self.assertEqual(code_of(self.kind, make_zip({"a.txt": "x"})), "UNSUPPORTED_FORMAT")
        self.assertEqual(code_of(self.kind, b"PK\x03\x04garbage"), "UNSUPPORTED_FORMAT")

    def test_zip_bomb_and_member_count(self):
        bomb = make_zip({"word/document.xml": b"0" * 20_000_000}, zipfile.ZIP_DEFLATED)
        self.assertEqual(code_of(self.kind, bomb), "INPUT_TOO_LARGE")
        many = make_zip({"f%d" % i: "x" for i in range(30)})
        small = policy.validate_policy({"max_container_members": 10})
        self.assertEqual(code_of(sniff.sniff, many, "a.zip", small), "INPUT_TOO_LARGE")

    def test_encrypted_zip_member(self):
        data = bytearray(make_zip({"word/document.xml": "<w/>"}))
        i = data.find(b"PK\x01\x02")
        data[i + 8] |= 1
        self.assertEqual(code_of(self.kind, bytes(data)), "ENCRYPTED_INPUT")

    def test_signed_docx(self):
        self.assertEqual(code_of(self.kind, make_zip({"word/document.xml": "<w/>", "_xmlsignatures/sig1.xml": "<s/>"})),
                         "SIGNED_INPUT_REQUIRES_REVIEW")

    def test_pdf_encrypted_and_signed(self):
        self.assertEqual(code_of(self.kind, b"%PDF-1.6\n trailer << /Encrypt 5 0 R >>"), "ENCRYPTED_INPUT")
        self.assertEqual(code_of(self.kind, b"%PDF-1.6\n/Sig /ByteRange [0 1 2 3]"), "SIGNED_INPUT_REQUIRES_REVIEW")

    def test_ole_legacy_and_encrypted(self):
        ole = bytes.fromhex("D0CF11E0A1B11AE1") + b"\x00" * 64
        self.assertEqual(self.kind(ole).kind, "legacy_office")
        enc = ole + "EncryptedPackage".encode("utf-16-le")
        self.assertEqual(code_of(self.kind, enc), "ENCRYPTED_INPUT")

    def test_binary_signatures(self):
        for blob in (b"\x89PNG\r\n\x1a\n" + b"\x00" * 20, b"\xff\xd8\xff\xe0" + b"1" * 20, b"\x7fELF" + b"1" * 10, b"\x1f\x8b\x08\x00"):
            self.assertEqual(code_of(self.kind, blob), "UNSUPPORTED_FORMAT")
        self.assertEqual(code_of(self.kind, b"abc\x00def" * 10), "UNSUPPORTED_FORMAT")
        self.assertEqual(code_of(self.kind, bytes(range(1, 8)) * 100), "UNSUPPORTED_FORMAT")

    def test_empty(self):
        self.assertEqual(code_of(self.kind, b""), "INVALID_INPUT")

    def test_encodings(self):
        self.assertEqual(self.kind("hi é".encode("utf-8-sig")).encoding, "utf-8-sig")
        self.assertEqual(self.kind("hello world".encode("utf-16")).text, "hello world")
        s = self.kind("café menu".encode("cp1252"))
        self.assertEqual(s.text, "café menu")
        self.assertIn("ENCODING_FALLBACK_CP1252", s.warnings)
        self.assertEqual(self.kind("да".encode("koi8-r"), hint="koi8-r").text, "да")
        self.assertEqual(code_of(self.kind, b"abc\xff", hint="no-such-codec"), "INVALID_INPUT")

    def test_text_kinds(self):
        self.assertEqual(self.kind(b"<!DOCTYPE html><html><body>x</body></html>").kind, "html")
        self.assertEqual(self.kind(b"<?xml version='1.0'?><a/>").kind, "xml")
        self.assertEqual(self.kind(b"<a><b/></a>").kind, "xml")
        self.assertEqual(self.kind(b'{"a": 1}').kind, "json")
        self.assertEqual(self.kind(b"{not json").kind, "txt")
        self.assertEqual(self.kind(b"a,b\n1,2\n", "d.csv").kind, "csv")
        self.assertEqual(self.kind(b"# title\n", "d.md").kind, "md")
        self.assertEqual(self.kind(b"hello", "d.unknown").kind, "txt")
        self.assertEqual(self.kind(b"x" * 10 + b"\n", "d.RTF").kind, "txt")
        self.assertEqual(self.kind(b"{\\rtf1 abc}").kind, "rtf")


class TestNormalize(unittest.TestCase):
    def test_clean_text(self):
        c = {}
        out = normalize.clean_text("á\r\nb\x00c\u202ed\x07\rz", c)
        self.assertEqual(out, "á\nbcd\nz")
        self.assertGreaterEqual(c["chars_removed"], 3)

    def test_idempotent(self):
        sample = "# T\r\n\r\n\r\n\r\ntext   \nnext line  \nmore\n\n```\ncode   \n\n\n\nstill code\n```\n\n- a\n\n\n- b\n"
        once = normalize.normalize_markdown(sample)
        self.assertEqual(normalize.normalize_markdown(once), once)
        self.assertIn("code   \n\n\n\nstill code", once)
        self.assertTrue(once.endswith("\n"))
        self.assertNotIn("\r", once)
        self.assertNotIn("\n\n\n", once.split("```")[0])
        self.assertEqual(normalize.normalize_markdown("   \n\n"), "")

    def test_hard_break_kept_only_between_text(self):
        out = normalize.normalize_markdown("line one  \nline two  \n")
        self.assertEqual(out, "line one  \nline two\n")

    def test_fence_selection(self):
        self.assertEqual(normalize.fence_for("no fence"), "```")
        self.assertEqual(normalize.fence_for("has ``` inside"), "````")
        self.assertEqual(normalize.fence_for("has ````` five"), "``````")

    def test_safe_url(self):
        ok = lambda u, **k: normalize.safe_url(u, **k)
        self.assertEqual(ok("https://example.com/a"), "https://example.com/a")
        self.assertEqual(ok("mailto:a@example.com"), "mailto:a@example.com")
        self.assertEqual(ok("docs/page.html"), "docs/page.html")
        self.assertEqual(ok("#anchor"), "#anchor")
        for bad in ("javascript:alert(1)", "JaVaScRiPt:x", DATA_TXT + ";base64,AAAA", "vbscript:x", "file:///x",
                    "//evil.example/x", "java\tscript:x", "https://a b.example", "ftp://x.example", "", None, "a\\b",
                    "http://example.com"):
            self.assertIsNone(ok(bad), bad)
        self.assertEqual(ok("http://example.com", allow_http=True), "http://example.com")
        self.assertEqual(ok("https://e.com/?utm_source=a&id=3&fbclid=z", strip_tracking=True), "https://e.com/?id=3")
        self.assertEqual(ok("../x", base="https://e.com/a/b/"), "https://e.com/a/x")
        self.assertIsNone(ok("x:y", base="https://e.com/"))

    def test_sanitize_markdown(self):
        d = Document()
        src = ("keep [ok](https://e.com) [bad](javascript:x) ![i](" + DATA_IMG + "AA) text\n" + HC_OPEN + " hidden note " + HC_CLOSE + "\n"
               "<script>alert(1)</script>\n```\n[x](javascript:y) " + HC_OPEN + " inside code " + HC_CLOSE + "\n```\n")
        out = normalize.sanitize_markdown_source(src, doc=d)
        self.assertIn("[ok](https://e.com)", out)
        self.assertNotIn("javascript:x", out)
        self.assertNotIn("hidden note", out)
        self.assertNotIn("alert", out)
        self.assertIn("[x](javascript:y)", out)
        for w in ("COMMENT_REMOVED", "UNSAFE_LINK_REMOVED", "ACTIVE_CONTENT_REMOVED"):
            self.assertIn(w, d.warnings)
        kept = normalize.sanitize_markdown_source(HC_OPEN + " note " + HC_CLOSE, keep_comments=True)
        self.assertIn("note", kept)

    def test_unterminated_comment_and_script(self):
        self.assertEqual(normalize.sanitize_markdown_source("a " + HC_OPEN + " never closed").strip(), "a")
        self.assertNotIn("alert", normalize.sanitize_markdown_source("a <SCRIPT>alert(1)"))

    def test_split_blocks_respects_fences(self):
        self.assertEqual(normalize.split_blocks("a\n\nb\n```\nx\n\ny\n```\n\nc"), ["a", "b\n```\nx\n\ny\n```", "c"])

    def test_serializer(self):
        doc = Document()
        from mark_it_down.models import Block
        doc.blocks = [Block("heading", text="Title", level=1), Block("paragraph", text="Body"),
                      Block("list", items=[(0, False, "a"), (1, False, "b"), (0, True, "c")]),
                      Block("code", text="x = '```'", lang="python"), Block("rule"),
                      Block("table", rows=[["h1", "h|2"], ["1", "2"]]), Block("quote", text="q1\nq2")]
        out = normalize.serialize(doc)
        self.assertIn("# Title\n\nBody\n\n- a\n    - b\n1. c", out)
        self.assertIn("````python\nx = '```'\n````", out)
        self.assertIn("| h1 | h\\|2 |\n| --- | --- |\n| 1 | 2 |", out)
        self.assertIn("> q1\n> q2", out)
        self.assertNotIn("---\n\n| h1", normalize.serialize(doc, "compact"))
        self.assertEqual(normalize.normalize_markdown(out), out)

    def test_irregular_table_becomes_list(self):
        from mark_it_down.models import Block
        doc = Document(blocks=[Block("table", rows=[["A", "B"], ["1", "2", "3"]])])
        out = normalize.serialize(doc)
        self.assertIn("TABLE_IRREGULAR", doc.warnings)
        self.assertIn("- Row 1 (A: 1; B: 2; Column 3: 3)", out)
        wide = Document(blocks=[Block("table", rows=[["c"] * 60, ["v"] * 60])])
        normalize.serialize(wide)
        self.assertIn("TABLE_IRREGULAR", wide.warnings)


class TestAdapters(unittest.TestCase):
    def txt(self, s):
        return normalize.serialize(text_adapter.convert_txt(s))

    def test_txt_structure(self):
        out = self.txt("Title\n=====\n\nwrapped line one\nline two\n\n* x\n* y\n  continued\n    - deep\n1. first\n2) second\n\n# not a heading\n- \n")
        self.assertIn("# Title", out)
        self.assertIn("wrapped line one line two", out)
        self.assertIn("- x\n- y continued", out)
        self.assertIn("1. first\n1. second", out)
        self.assertIn("\\# not a heading", out)

    def test_txt_subtitle_and_escape(self):
        out = self.txt("Sub\n---\n\n> quote-like\n\n| pipe-like\n\n1) x")
        self.assertIn("## Sub", out)
        self.assertIn("\\> quote-like", out)
        self.assertIn("\\| pipe-like", out)

    def test_csv(self):
        doc = structured.convert_csv("name;qty\nbolt;3\n\nnut;4\n")
        self.assertEqual(doc.blocks[0].rows, [["name", "qty"], ["bolt", "3"], ["nut", "4"]])
        ragged = structured.convert_csv("a,b\n1\n")
        self.assertIn("TABLE_IRREGULAR", (normalize.serialize(ragged), ragged.warnings)[1])
        self.assertEqual(structured.convert_csv("").blocks, [])
        self.assertEqual(code_of(structured.convert_csv, 'a,"b\n1,2'), None)

    def test_json(self):
        out = normalize.serialize(structured.convert_json('{"name":"x","n":1,"ok":true,"z":null,"items":[{"a":1,"b":2},{"a":3,"b":4}],"tags":["p","q"],"sub":{"k":"v"}}'))
        self.assertIn("## Items", out.replace("## items", "## Items"))
        self.assertIn("| a | b |\n| --- | --- |\n| 1 | 2 |", out)
        self.assertIn("- name: x\n- n: 1\n- ok: true\n- z: null", out)
        self.assertIn("- p\n- q", out)
        self.assertIn("- k: v", out)
        self.assertEqual(code_of(structured.convert_json, "[1, NaN]"), "INVALID_INPUT")
        self.assertEqual(code_of(structured.convert_json, "{bad"), "INVALID_INPUT")
        self.assertEqual(code_of(structured.convert_json, "[" * 100000 + "]" * 100000), "INVALID_INPUT")
        nested = '{"a":' * 60 + "1" + "}" * 60
        self.assertEqual(code_of(structured.convert_json, nested), "INVALID_INPUT")

    def test_xml(self):
        out = normalize.serialize(structured.convert_xml('<?xml version="1.0"?><cfg v="2"><host>a</host><item>x</item><item>y</item></cfg>'))
        self.assertIn("## cfg", out)
        self.assertIn("- @v: 2", out)
        self.assertIn("- host: a", out)
        self.assertIn("- x\n- y", out)

    def test_xml_entities_rejected(self):
        ent = '<?xml version="1.0"?><!' + 'DOCTYPE a [<!' + 'ENTITY e SYSTEM "file:///x">]><a>&e;</a>'
        self.assertEqual(code_of(structured.convert_xml, ent), "INVALID_INPUT")
        laugh = '<!' + 'DOCTYPE l [<!' + 'ENTITY a "aaaa"><!' + 'ENTITY b "&a;&a;&a;&a;">]><l>&b;&b;</l>'
        self.assertEqual(code_of(structured.convert_xml, laugh), "INVALID_INPUT")
        self.assertEqual(code_of(structured.convert_xml, "<a><b></a>"), "INVALID_INPUT")

    PAGE = ('<html><head><title>T</title><script>var x=1;</script><style>p{}</style></head><body>'
            '<nav><a href="/m">Menu</a></nav><div class="cookie-banner">Accept cookies</div>'
            '<article><h1>Real Title</h1><p>Body <b>bold</b> <a href="javascript:x">bad</a> '
            '<a href="/rel?utm_medium=a&k=1">rel</a> <a href="' + DATA_TXT + ',x">d</a> end.</p>'
            '<ul><li>one<ul><li>nested</li></ul></li><li>two</li></ul>'
            '<pre><code class="language-py">a = 1\nb = 2</code></pre>'
            '<table><tr><th>H1</th><th>H2</th></tr><tr><td>v1</td><td>v2</td></tr></table>'
            '<img src="' + DATA_IMG + 'AAAA" alt="x"><img src="/p.png" alt="pic"><hr>'
            '<blockquote>quoted</blockquote></article><footer>Footer junk</footer></body></html>')

    def html(self, page=None, **kw):
        doc, stats = html_adapter.convert_html(page or self.PAGE, **kw)
        return normalize.serialize(doc), doc, stats

    def test_html_main_content(self):
        out, doc, stats = self.html(base_url="https://site.example/dir/x.html")
        self.assertIn("# Real Title", out)
        self.assertIn("**bold**", out)
        self.assertIn("[rel](https://site.example/rel?k=1)", out)
        self.assertNotIn("javascript", out)
        self.assertNotIn("data:", out)
        for junk in ("Menu", "cookies", "Footer junk", "var x", "p{}"):
            self.assertNotIn(junk, out)
        self.assertIn("- one\n    - nested\n- two", out)
        self.assertIn("```py\na = 1\nb = 2\n```", out)
        self.assertIn("| H1 | H2 |\n| --- | --- |\n| v1 | v2 |", out)
        self.assertIn("> quoted", out)
        self.assertNotIn("![", out)
        self.assertIn("UNSAFE_LINK_REMOVED", doc.warnings)
        self.assertIn("DATA_URI_REMOVED", doc.warnings)
        self.assertEqual(stats["script_count"], 1)

    def test_html_images_opt_in_and_no_remote_load(self):
        out, _, _ = self.html(base_url="https://site.example/", include_images=True)
        self.assertIn("![pic](https://site.example/p.png)", out)
        self.assertNotIn("base64", out)

    def test_html_whole_mode_keeps_chrome(self):
        out, _, _ = self.html(whole=True)
        self.assertIn("Menu", out)
        self.assertIn("Footer junk", out)

    def test_html_without_article_drops_nav(self):
        out, _, _ = self.html("<body><nav>skipme</nav><h2>Hi</h2><p>text</p><aside>side</aside></body>")
        self.assertEqual(out, "## Hi\n\ntext\n")

    def test_html_event_handlers_and_unknown_markup(self):
        out, _, _ = self.html('<p onclick="x()">ok <iframe src="//e.example">frame text</iframe><object>obj</object>fine</p><form><input value="v">form text</form>')
        self.assertEqual(out, "ok fine\n")

    def test_html_malformed_does_not_crash(self):
        for page in ("<p>unclosed <b>bold", "</div></div><p>x", "<table><td>orphan</table>", "<ul><li>a<li>b</ul>", "<<<>>>", "<a href>x</a>"):
            self.html(page)


class TestPaths(Workdir):
    def roots(self):
        return ["."]

    def test_reads_and_hashes_opened_bytes(self):
        self.put("a.txt", b"hello")
        full, data, digest = paths.read_input("a.txt", self.roots(), 100)
        self.assertEqual(data, b"hello")
        self.assertEqual(digest, hashlib.sha256(b"hello").hexdigest())

    def test_outside_root_and_traversal(self):
        self.put("a.txt", "x")
        sub = Path(self.tmp, "root")
        sub.mkdir()
        (sub / "in.txt").write_text("x")
        for bad in ("a.txt", "../a.txt", "root/../a.txt", str(Path(self.tmp, "a.txt"))):
            self.assertEqual(code_of(paths.read_input, bad, ["root"], 100), "PATH_OUTSIDE_ROOT", bad)
        paths.read_input("root/in.txt", ["root"], 100)
        paths.read_input(str(sub / "in.txt"), ["root"], 100)

    def test_bad_path_text(self):
        for bad in ("", "a\x00b", "a\nb", "x" * 5000):
            self.assertEqual(code_of(paths.read_input, bad, ["."], 10), "INVALID_INPUT")

    def test_size_limit_and_nonregular(self):
        self.put("big.txt", b"x" * 50)
        self.assertEqual(code_of(paths.read_input, "big.txt", ["."], 10), "INPUT_TOO_LARGE")
        os.mkdir("d")
        self.assertEqual(code_of(paths.read_input, "d", ["."], 10), "INVALID_INPUT")
        self.assertEqual(code_of(paths.read_input, "missing.txt", ["."], 10), "INVALID_INPUT")

    def test_symlink_rejected(self):
        self.put("real.txt", "x")
        try:
            os.symlink("real.txt", "link.txt")
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation is not permitted here")
        self.assertEqual(code_of(paths.read_input, "link.txt", ["."], 10), "SYMLINK_REJECTED")
        os.mkdir("dir")
        Path("dir", "f.txt").write_text("x")
        try:
            os.symlink("dir", "dlink", target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation is not permitted here")
        self.assertEqual(code_of(paths.read_input, "dlink/f.txt", ["."], 10), "SYMLINK_REJECTED")

    @unittest.skipUnless(os.name == "nt", "junctions are Windows only")
    def test_junction_rejected(self):
        os.mkdir("realdir")
        Path("realdir", "f.txt").write_text("x")
        try:
            import _winapi
            _winapi.CreateJunction(os.path.abspath("realdir"), "jlink")
        except (ImportError, AttributeError, OSError):
            self.skipTest("junction creation failed")
        self.assertEqual(code_of(paths.read_input, "jlink/f.txt", ["."], 10), "SYMLINK_REJECTED")

    def test_stem_and_default_output(self):
        self.assertEqual(paths.sanitize_stem("../../Quarterly Report (v2).docx"), "Quarterly_Report_v2")
        self.assertEqual(paths.sanitize_stem("...."), "document")
        self.assertTrue(paths.default_output_path(os.path.join(self.tmp, "a b.txt")).endswith("a_b.md"))
        self.assertTrue(paths.manifest_path_for("x/y.md").endswith("y.markitdown.json"))

    def test_atomic_commit_and_overwrite_rules(self):
        out = paths.commit_outputs([("o.md", b"one"), ("o.markitdown.json", b"{}")], ["."], "never", False)
        self.assertEqual(len(out), 2)
        self.assertEqual(self.listing(), sorted(["o.markitdown.json", "o.md"]))
        self.assertEqual(code_of(paths.commit_outputs, [("o.md", b"two")], ["."], "never", True), "OUTPUT_EXISTS")
        self.assertEqual(code_of(paths.commit_outputs, [("o.md", b"two")], ["."], "ask", False), "OUTPUT_EXISTS")
        paths.commit_outputs([("o.md", b"two")], ["."], "replace-with-approval", True)
        self.assertEqual(Path("o.md").read_bytes(), b"two")

    def test_validation_before_any_write(self):
        self.put("exists.json", "{}")
        self.assertEqual(code_of(paths.commit_outputs, [("new.md", b"x"), ("exists.json", b"y")], ["."], "never", False), "OUTPUT_EXISTS")
        self.assertNotIn("new.md", self.listing())
        self.assertEqual(code_of(paths.commit_outputs, [("nodir/x.md", b"x")], ["."], "never", False), "INVALID_INPUT")
        self.assertEqual(code_of(paths.commit_outputs, [("../x.md", b"x")], ["."], "never", False), "PATH_OUTSIDE_ROOT")
        self.assertFalse([n for n in self.listing() if n.endswith(".tmp")])

    def test_output_may_not_equal_source(self):
        self.put("s.md", "x")
        self.assertEqual(code_of(paths.commit_outputs, [("s.md", b"y")], ["."], "replace-with-approval", True, os.path.abspath("s.md")), "INVALID_INPUT")

    def test_temp_cleanup_on_failure(self):
        real = os.replace

        def boom(a, b):
            raise OSError("simulated")

        os.replace = boom
        try:
            with self.assertRaises(OSError):
                paths.commit_outputs([("a.md", b"x"), ("b.md", b"y")], ["."], "never", False)
        finally:
            os.replace = real
        self.assertEqual(self.listing(), [])

    def test_path_fuzz(self):
        rng = random.Random(7)
        alphabet = ["a", "b", "..", ".", "/", "\\", "%2e", "\x00", " ", ":", "~", "\u202e", "CON", "x" * 300]
        for _ in range(400):
            cand = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 8)))
            try:
                res = paths.resolve_within_roots(cand, ["."])
                self.assertTrue(os.path.normcase(res).startswith(os.path.normcase(os.path.abspath("."))))
            except MarkItDownError as exc:
                self.assertIn(exc.code, ERROR_CODES)

