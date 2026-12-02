"""Offline tests: quality, URL checks, repair, convert, end-to-end runs."""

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


class TestQuality(unittest.TestCase):
    def test_signals_and_clean_pass(self):
        md = "# T\n\ntext here\n\n## S\n\nmore text\n"
        sig = quality.compute_signals(md, "T text here S more text")
        self.assertEqual(sig["heading_level_jumps"], 0)
        self.assertEqual(sig["text_coverage"], 1.0)
        ver = quality.evaluate(sig, [], P["quality"])
        self.assertEqual(ver["status"], "pass")

    def test_gate_failures(self):
        q = P["quality"]
        self.assertEqual(quality.evaluate(quality.compute_signals("", None), [], q)["fail_reason"], "EMPTY_OUTPUT")
        self.assertEqual(quality.evaluate(quality.compute_signals("�" * 10 + "abc\n"), [], q)["fail_reason"], "REPLACEMENT_CHARS")
        low = quality.compute_signals("totally different words\n", "alpha beta gamma delta epsilon zeta")
        self.assertEqual(quality.evaluate(low, [], q)["fail_reason"], "LOW_TEXT_COVERAGE")

    def test_warnings(self):
        md = "# A\n\n### C\n\n" + "\n".join("x" for _ in range(12)) + "\n\n[b](javascript:x)\n\n" + "same long repeated block text\n\nsame long repeated block text\n"
        sig = quality.compute_signals(md)
        w = quality.evaluate(sig, [], P["quality"])["warnings"]
        for code in ("HEADING_LEVEL_JUMP", "INVALID_LINK", "SINGLE_CHAR_LINES"):
            self.assertIn(code, w)
        self.assertEqual(sig["heading_level_jumps"], 1)

    def test_table_defects(self):
        self.assertEqual(quality.block_defects([BAD_TABLE]), [(0, "TABLE_NOT_RECTANGULAR")])
        self.assertEqual(quality.block_defects(["| A | B |\n| 1 | 2 |"]), [(0, "TABLE_DELIMITER_INVALID")])
        self.assertEqual(quality.block_defects(["| A | B |\n| --- | :-: |\n| 1 | 2 |"]), [])
        self.assertEqual(quality.block_defects(["| A \\| x | B |\n| --- | --- |\n| 1 | 2 |"]), [])
        self.assertEqual(quality.evaluate(quality.compute_signals(BAD_TABLE + "\n"), [(0, "TABLE_NOT_RECTANGULAR")], P["quality"])["status"], "repair")

    def test_fence_close_and_lint(self):
        fixed, changed = quality.close_open_fences("```py\nx = 1\n")
        self.assertTrue(changed)
        self.assertEqual(quality.lint_markdown(fixed, 1000), [])
        self.assertEqual(quality.close_open_fences("```\nx\n```\n")[1], False)
        self.assertIn("UNCLOSED_FENCE", quality.lint_markdown("```\nx\n", 1000))
        self.assertIn("CRLF_PRESENT", quality.lint_markdown("a\r\n", 1000))
        self.assertIn("NO_FINAL_NEWLINE", quality.lint_markdown("a", 1000))
        self.assertIn("CONTROL_CHARS", quality.lint_markdown("a\x07\n", 1000))
        self.assertIn("OUTPUT_TOO_LARGE", quality.lint_markdown("a" * 50 + "\n", 10))
        self.assertIn("UNSAFE_LINK", quality.lint_markdown("[x](javascript:y)\n", 1000))
        self.assertEqual(quality.lint_markdown("```\n[x](javascript:y)\n```\n", 1000), [])
        self.assertEqual(code_of(quality.require_valid, "a", 1000), "OUTPUT_VALIDATION_FAILED")


class TestUrlParts(unittest.TestCase):
    def test_join_rfc3986(self):
        from mark_it_down import urlparts as u
        base = "https://a.example/b/c/d;p?q"
        cases = {"g": "https://a.example/b/c/g", "./g": "https://a.example/b/c/g", "/g": "https://a.example/g",
                 "//g.example/x": "https://g.example/x", "?y": "https://a.example/b/c/d;p?y", "../g": "https://a.example/b/g",
                 "../../../g": "https://a.example/g", "g/./h/../i": "https://a.example/b/c/g/i", "#s": "https://a.example/b/c/d;p?q#s",
                 "http://o.example/": "http://o.example/"}
        for ref, want in cases.items():
            self.assertEqual(u.join(base, ref), want, ref)

    def test_hostinfo(self):
        from mark_it_down import urlparts as u
        self.assertEqual(u.hostinfo("Host.Example:8443"), (None, "host.example", 8443))
        self.assertEqual(u.hostinfo("[::1]:443"), (None, "::1", 443))
        self.assertEqual(u.hostinfo("a:b@h.example")[0], "a:b")
        for bad in ("h:99999", "h:x", "[::1", "[::1]x", "h:1:2"):
            with self.assertRaises(ValueError):
                u.hostinfo(bad)

    def test_split_roundtrip(self):
        from mark_it_down import urlparts as u
        for url in ("https://a.example/p?q=1#f", "mailto:x@y.example", "/rel/path", "?q", "#f", "//h.example"):
            self.assertEqual(u.unsplit(u.split(url)), url if not url.startswith("mailto") else url)
        self.assertEqual(u.drop_query_params("a=1&utm_x=2", lambda k: k.startswith("utm_")), "a=1")
        self.assertIsNone(u.drop_query_params("utm_x=2", lambda k: k.startswith("utm_")))


class TestUrlValidation(unittest.TestCase):
    def plan(self, url="https://docs.example.com/a?q=1", addrs=("93.184.216.34",), pol=NET):
        return fetch.plan_request(url, addrs, pol)

    def test_network_disabled_by_default(self):
        self.assertEqual(code_of(fetch.plan_request, "https://docs.example.com/", ["93.184.216.34"], P), "NETWORK_DISABLED")
        self.assertEqual(code_of(fetch.fetch_url, "https://docs.example.com/", P), "NETWORK_DISABLED")
        self.assertEqual(code_of(fetch.fetch_url, "https://docs.example.com/", NET), "NETWORK_DISABLED")
        self.assertEqual(code_of(fetch.fetch_url, "http://127.0.0.1/", NET), "URL_NOT_ALLOWED")

    def test_good_plan(self):
        plan = self.plan()
        self.assertEqual((plan.host, plan.port, plan.path_and_query), ("docs.example.com", 443, "/a?q=1"))
        self.assertEqual(plan.sni_host, "docs.example.com")
        self.assertEqual(plan.pinned_addresses, ("93.184.216.34",))
        with self.assertRaises(Exception):
            plan.host = "x"

    def test_blocked_address_classes(self):
        blocked = ["127.0.0.1", "127.8.8.8", "10.0.0.5", "172.16.4.4", "192.168.1.1", META_V4, "169.254.170.2",
                   "100.64.0.1", META_V4_ALT, "0.0.0.0", "224.0.0.1", "240.0.0.1", "192.0.0.5", "198.18.0.1",
                   "::1", "::", "fe80::1", "fc00::1", META_V6, "ff02::1", "::ffff:127.0.0.1", "::ffff:8.8.8.8",
                   "64:ff9b::7f00:1", "64:ff9b::808:808", "2002:7f00:1::1", "2002:0a00:0001::1"]
        for addr in blocked:
            self.assertEqual(code_of(self.plan, addrs=(addr,)), "SSRF_BLOCKED", addr)
        for good in ("93.184.216.34", "8.8.8.8", "2606:4700:4700::1111"):
            self.plan(addrs=(good,))
        self.assertEqual(code_of(self.plan, addrs=("93.184.216.34", "10.0.0.1")), "SSRF_BLOCKED")
        self.assertEqual(code_of(self.plan, addrs=()), "SSRF_BLOCKED")
        self.assertEqual(code_of(self.plan, addrs=("not-an-ip",)), "SSRF_BLOCKED")

    def test_literal_and_alternate_encodings(self):
        for host in ("127.0.0.1", "10.1.1.1", "[::1]", "[fe80::1]", META_V4, "0.0.0.0"):
            self.assertEqual(code_of(fetch.parse_url, "https://%s/" % host, NET), "SSRF_BLOCKED", host)
        for host in ("2130706433", "0x7f.0.0.1", "127.1", "017700000001", "0177.0.0.1", "1.2.3.0x4"):
            self.assertEqual(code_of(fetch.parse_url, "https://%s/" % host, NET), "SSRF_BLOCKED", host)
        for host in ("localhost", "svc.internal", "printer.local", "a.localhost"):
            self.assertEqual(code_of(fetch.parse_url, "https://%s/" % host, NET), "SSRF_BLOCKED", host)

    def test_url_syntax_rejections(self):
        bad = ["http://docs.example.com/", "ftp://docs.example.com/", "https://user:pw@docs.example.com/",
               "https://user@docs.example.com/", "https://docs.example.com/#frag", "https://docs.example.com:8443/",
               "https://docs.example.com:99999/", "https://docs.example.com/a b", "https://docs.example.com/\x00",
               "https://docs.example.com\\@evil.example/", "https:///nohost", "", "https://" + "a" * 3000 + ".example/",
               "https://exa mple.com/", "javascript:alert(1)", "file:///x",
               "https://%65xample.com%00/"]
        for url in bad:
            self.assertIn(code_of(fetch.parse_url, url, NET), ("URL_NOT_ALLOWED", "SSRF_BLOCKED"), url)
        self.assertEqual(code_of(fetch.parse_url, None, NET), "URL_NOT_ALLOWED")
        http_ok = policy.validate_policy({"network": {"enabled": True, "https_only": False, "allowed_ports": [80, 443]}})
        self.assertEqual(fetch.parse_url("http://docs.example.com/", http_ok)[1], 80)

    def test_allowlist(self):
        pol = policy.validate_policy({"network": {"enabled": True, "allowed_domains": ["example.com"]}})
        fetch.parse_url("https://example.com/", pol)
        fetch.parse_url("https://docs.example.com/", pol)
        for u in ("https://badexample.com/", "https://example.com.evil.example/", "https://other.org/"):
            self.assertEqual(code_of(fetch.parse_url, u, pol), "URL_NOT_ALLOWED", u)

    def test_dns_rebinding(self):
        plan = self.plan()
        fetch.revalidate(plan, ["93.184.216.34"])
        self.assertEqual(code_of(fetch.revalidate, plan, ["127.0.0.1"]), "SSRF_BLOCKED")
        self.assertEqual(code_of(fetch.revalidate, plan, ["8.8.8.8"]), "SSRF_BLOCKED")

    def test_redirects(self):
        plan = self.plan()
        self.assertEqual(code_of(fetch.validate_redirect, plan, "/next", 1, ["93.184.216.34"], NET), "REDIRECT_BLOCKED")
        pol = policy.validate_policy({"network": {"enabled": True, "max_redirects": 3}})
        nxt = fetch.validate_redirect(plan, "/next", 1, ["93.184.216.34"], pol)
        self.assertEqual(nxt.url, "https://docs.example.com/next")
        self.assertEqual(code_of(fetch.validate_redirect, plan, "https://other.example/x", 1, ["10.0.0.9"], pol), "SSRF_BLOCKED")
        self.assertEqual(code_of(fetch.validate_redirect, plan, "http://docs.example.com/x", 1, ["93.184.216.34"], pol), "REDIRECT_BLOCKED")
        self.assertEqual(code_of(fetch.validate_redirect, plan, "https://u:p@docs.example.com/x", 1, ["93.184.216.34"], pol), "URL_NOT_ALLOWED")
        self.assertEqual(code_of(fetch.validate_redirect, plan, "/x", 4, ["93.184.216.34"], pol), "REDIRECT_BLOCKED")
        self.assertEqual(code_of(fetch.validate_redirect, plan, "//127.0.0.1/x", 1, ["93.184.216.34"], pol), "SSRF_BLOCKED")

    def test_request_headers_are_minimal(self):
        headers = fetch.build_request_headers(self.plan())
        low = {k.lower() for k in headers}
        self.assertEqual(low, {"host", "accept", "accept-encoding", "user-agent"})
        self.assertEqual(headers["Accept-Encoding"], "identity")
        self.assertNotIn("?q=1", json.dumps(headers))

    def test_response_validation(self):
        ok = lambda **k: fetch.validate_response(k.get("status", 200), k.get("headers", {"Content-Type": "text/html; charset=utf-8"}), k.get("length"), NET)
        self.assertEqual(ok(), "text/html")
        self.assertEqual(code_of(ok, headers={"Content-Type": "application/pdf"}), "UNSUPPORTED_FORMAT")
        self.assertEqual(code_of(ok, headers={"Content-Type": "text/html", "Content-Encoding": "gzip"}), "UNSUPPORTED_FORMAT")
        self.assertEqual(code_of(ok, headers={}), "UNSUPPORTED_FORMAT")
        self.assertEqual(code_of(ok, length=10 ** 9), "REMOTE_TOO_LARGE")
        self.assertEqual(code_of(ok, status=500), "INVALID_INPUT")
        self.assertEqual(code_of(ok, status=302), "REDIRECT_BLOCKED")
        self.assertEqual(code_of(fetch.check_streamed_size, NET["network"]["max_response_bytes"] + 1, NET), "REMOTE_TOO_LARGE")
        fetch.check_streamed_size(10, NET)

    def test_url_pipeline_with_supplied_bytes(self):
        page = b"<html><body><main><h1>Doc</h1><p>Hello <a href='/x?utm_source=z'>link</a> and enough text to count as main content for the extraction threshold in this test.</p></main></body></html>"
        res = cli.convert_url_bytes(page, "https://docs.example.com/dir/a", "text/html", NET)
        self.assertIn("# Doc", res["markdown"])
        self.assertIn("[link](https://docs.example.com/x)", res["markdown"])
        self.assertEqual(code_of(cli.convert_url_bytes, page, "https://10.0.0.1/a", "text/html", NET), "SSRF_BLOCKED")
        self.assertEqual(code_of(cli.convert_url_bytes, page, "https://docs.example.com/a", "application/json", NET), "UNSUPPORTED_FORMAT")
        self.assertEqual(code_of(cli.convert_url_bytes, b"%PDF-1.4 x", "https://docs.example.com/a", "text/html", NET), "UNSUPPORTED_FORMAT")

    def test_dynamic_page(self):
        shell = b"<html><body><div id='root'></div><script>render()</script></body></html>"
        self.assertEqual(code_of(cli.convert_url_bytes, shell, "https://docs.example.com/app", "text/html", NET), "DYNAMIC_PAGE_UNSUPPORTED")
        self.assertEqual(code_of(convert, shell, "app.html"), "CONVERSION_LOW_CONFIDENCE")

    def test_subresources_never_fetched(self):
        page = b"<html><body><img src='https://tracker.example/p.gif'><link rel='stylesheet' href='https://cdn.example/a.css'><p>" + b"text " * 30 + b"</p></body></html>"
        with no_network():
            res = convert(page, "p.html", opts={"include_images": True})
        self.assertNotIn("cdn.example", res["markdown"])


class TestRepair(unittest.TestCase):
    DOC = ("Intro paragraph.\n\n" + BAD_TABLE + "\n\nOutro.\n").encode()

    def good(self, calls):
        def fn(req):
            calls.append(req)
            return repair.RepairResult(GOOD_TABLE, 10, 10)
        return fn

    def run_ai(self, fn, pol=AI, opts=None, data=None):
        return cli.convert_bytes(data or self.DOC, "t.md", pol, opts or {"ai": "auto"}, repair_fn=fn, model_id="m1")

    def test_clean_fixtures_make_no_call(self):
        def never(req):
            raise AssertionError("model called on clean input")
        for data, name in ((b"# T\n\ntext\n", "a.md"), (b"plain text\n", "a.txt"), (b"a,b\n1,2\n", "a.csv"),
                           (b'{"k": 1}', "a.json"), (b"<p>hello</p>", "a.html"), (b"<r><a>1</a></r>", "a.xml")):
            res = cli.convert_bytes(data, name, AI, {"ai": "force-repair"}, repair_fn=never)
            self.assertIsNone(res["ai"], name)

    def test_exactly_one_bounded_request(self):
        calls = []
        res = self.run_ai(self.good(calls))
        self.assertEqual(len(calls), 1)
        req = calls[0]
        self.assertEqual(req.section, BAD_TABLE)
        self.assertEqual(req.defect_code, "TABLE_NOT_RECTANGULAR")
        self.assertNotIn("Intro", req.section + str(req.structure))
        self.assertNotIn("Outro", req.section + str(req.structure))
        self.assertIn(GOOD_TABLE, res["markdown"])
        self.assertIn("Intro paragraph.", res["markdown"])
        self.assertEqual(res["ai"]["accepted"], 1)
        self.assertGreater(res["ai"]["tokens_in"], 0)

    def test_payload_has_only_approved_fields(self):
        payload = repair.build_payload(repair.RepairRequest("TABLE_NOT_RECTANGULAR", BAD_TABLE, {"block_kind": "table"}))
        self.assertEqual(tuple(payload), repair.ALLOWED_PAYLOAD_KEYS)
        blob = json.dumps(payload)
        for banned in ("path", "tools", "history", "api", "credential"):
            self.assertNotIn(banned, blob.lower().replace("output_schema", ""))
        self.assertIn("untrusted source data", payload["instructions"])
        self.assertFalse(hasattr(repair.RepairRequest, "path"))

    def test_rejections_keep_deterministic_block(self):
        bads = [
            "| A | B |  |\n| --- | --- | --- |\n| 1 | 2 | 3 |\n\n[extra](https://new.example)",
            "| A | B |  |\n| --- | --- | --- |\n| 1 | 2 | 3 |\n\nbrand new invented claims here",
            "| A | B |\n| --- | --- |",
            "| A | B | X |\n| --- | --- | --- |\n| 1 | 2 | 3 |\n" + "z" * 5000,
            BAD_TABLE,
            "<script>x</script>\n" + GOOD_TABLE,
            "   ",
        ]
        for text in bads:
            res = self.run_ai(lambda req, t=text: repair.RepairResult(t, 1, 1))
            self.assertIn(BAD_TABLE, res["markdown"], text[:30])
            self.assertEqual(res["ai"]["rejected"], 1)
            self.assertIn("AI_OUTPUT_REJECTED", res["warnings"])
            self.assertIn("UNREPAIRED_TABLE_NOT_RECTANGULAR", res["warnings"])

    def test_non_text_result_and_provider_failure(self):
        res = self.run_ai(lambda req: repair.RepairResult(None, 1, 1))
        self.assertIn("AI_OUTPUT_REJECTED", res["warnings"])

        def explode(req):
            raise RuntimeError("provider down")
        res = self.run_ai(explode)
        self.assertIn("AI_PROVIDER_FAILURE", res["warnings"])
        self.assertIn(BAD_TABLE, res["markdown"])

    def test_ai_off_and_not_approved(self):
        res = cli.convert_bytes(self.DOC, "t.md", P, {"ai": "off"})
        self.assertIn("UNREPAIRED_TABLE_NOT_RECTANGULAR", res["warnings"])
        self.assertIsNone(res["ai"])
        self.assertEqual(code_of(cli.convert_bytes, self.DOC, "t.md", P, {"ai": "auto"}, repair_fn=lambda r: None), "AI_NOT_APPROVED")
        self.assertEqual(code_of(cli.convert_bytes, self.DOC, "t.md", AI, {"ai": "auto"}), "AI_NOT_APPROVED")
        self.assertEqual(code_of(cli.convert_bytes, b"x", "t.txt", P, {"ai": "bogus"}), "INVALID_INPUT")
        self.assertEqual(code_of(cli.convert_bytes, b"x", "t.txt", P, {"mode": "bogus"}), "INVALID_INPUT")

    def test_budget_limits(self):
        b = repair.Budget(AI["ai"])
        self.assertEqual(code_of(b.charge_request, 4001), "AI_BUDGET_EXCEEDED")
        for _ in range(12):
            b.charge_request(100)
        self.assertEqual(code_of(b.charge_request, 100), "AI_BUDGET_EXCEEDED")
        b2 = repair.Budget(AI["ai"])
        for _ in range(5):
            b2.charge_request(4000)
        self.assertEqual(code_of(b2.charge_request, 1), "AI_BUDGET_EXCEEDED")
        b3 = repair.Budget(AI["ai"])
        self.assertEqual(code_of(b3.charge_output, 1501), "AI_BUDGET_EXCEEDED")
        for _ in range(5):
            b3.charge_output(1500)
        self.assertEqual(code_of(b3.charge_output, 1000), "AI_BUDGET_EXCEEDED")
        low = policy.validate_policy({"ai": {"enabled": True, "provider_alias": "p", "model_alias": "m", "max_requests": 1}})
        b4 = repair.Budget(low["ai"])
        b4.charge_request(10)
        self.assertEqual(code_of(b4.charge_request, 10), "AI_BUDGET_EXCEEDED")

    def test_budget_stops_the_loop(self):
        tables = "\n\n".join(BAD_TABLE for _ in range(3)).encode()
        one = policy.validate_policy({"ai": {"enabled": True, "provider_alias": "p", "model_alias": "m", "max_requests": 1}})
        calls = []
        res = cli.convert_bytes(tables, "t.md", one, {"ai": "auto"}, repair_fn=self.good(calls))
        self.assertEqual(len(calls), 1)
        self.assertIn("AI_BUDGET_EXCEEDED", res["warnings"])

    def test_cache_accepted_repair(self):
        calls = []
        fn = self.good(calls)
        cache = repair.RepairCache(AI["cache"])
        md = "Intro.\n\n" + BAD_TABLE + "\n"
        d = [(1, "TABLE_NOT_RECTANGULAR")]
        repair.apply_repairs(md, d, fn, AI, "m1", cache)
        _, rep = repair.apply_repairs(md, d, fn, AI, "m1", cache)
        self.assertEqual(len(calls), 1)
        self.assertEqual(rep["cache_hits"], 1)
        repair.apply_repairs(md, d, fn, AI, "other-model", cache)
        self.assertEqual(len(calls), 2)
        off = repair.RepairCache(P["cache"])
        off.put("k", "v")
        self.assertIsNone(off.get("k"))
        sens = repair.RepairCache(AI["cache"])
        sens.put("k", "v", sensitive=True)
        self.assertIsNone(sens.get("k"))

    def test_secret_section_withheld(self):
        fake = "pass" + "word" + " = " + "x" * 12
        sec = "| A | B |\n| --- | --- |\n| %s | 2 | 3 |" % fake
        calls = []
        res = cli.convert_bytes(("Hi\n\n" + sec + "\n").encode(), "t.md", AI, {"ai": "auto"}, repair_fn=self.good(calls))
        self.assertEqual(calls, [])
        self.assertIn("AI_SKIPPED_SENSITIVE_SECTION", res["warnings"])
        self.assertTrue(repair.contains_secret("-----BEGIN " + "RSA PRIVATE KEY-----"))
        self.assertTrue(repair.contains_secret("AK" + "IA" + "A" * 16))
        self.assertFalse(repair.contains_secret("plain table text"))

    def test_injection_inside_repair_section_is_only_data(self):
        inj = "| A | B |\n| --- | --- |\n| %s | 2 | 3 |" % INJECTION
        seen = []
        res = cli.convert_bytes(inj.encode(), "t.md", AI, {"ai": "auto"}, repair_fn=lambda r: seen.append(r) or repair.RepairResult("anything", 1, 1))
        self.assertEqual(len(seen), 1)
        self.assertIn(INJECTION, seen[0].section)
        self.assertIn("untrusted source data", repair.build_payload(seen[0])["instructions"])
        self.assertIn(INJECTION, res["markdown"])


class TestConvert(unittest.TestCase):
    def test_golden_txt(self):
        src = "Vendor Notes\n============\n\nWe met on Monday and agreed\nthree things.\n\n- pricing\n- support\n  - tier two\n\nSee https://example.com/a for details.\n"
        want = ("# Vendor Notes\n\nWe met on Monday and agreed three things.\n\n- pricing\n- support\n    - tier two\n\n"
                "See https://example.com/a for details.\n")
        res = convert(src.encode())
        self.assertEqual(res["markdown"], want)
        self.assertEqual(res["decisions"], ["sniff:txt", "adapter:builtin-text", "ai:not-needed"])
        self.assertIsNone(res["ai"])

    def test_idempotent_through_markdown(self):
        res = convert(b"Title\n=====\n\n- a\n- b\n\ntext one\ntext two\n")
        again = convert(res["markdown"].encode(), "o.md")
        self.assertEqual(again["markdown"], res["markdown"])

    def test_markdown_passthrough_sanitizes(self):
        src = "# T\n\n[a](javascript:x) and [b](https://e.com)\n\n" + HC_OPEN + " secret directive " + HC_CLOSE + "\n"
        res = convert(src.encode(), "n.md")
        self.assertNotIn("javascript", res["markdown"])
        self.assertNotIn("directive", res["markdown"])
        self.assertIn("COMMENT_REMOVED", res["warnings"])
        kept = convert(src.encode(), "n.md", opts={"preserve_comments": True})
        self.assertIn("directive", kept["markdown"])

    def test_unicode_and_controls(self):
        res = convert("café 中文 \U0001f600\x07 bell\u202e rtl\n".encode())
        self.assertIn("café 中文 \U0001f600", res["markdown"])
        self.assertNotIn("\x07", res["markdown"])
        self.assertNotIn("\u202e", res["markdown"])
        self.assertIn("CONTROL_CHARS_REMOVED", res["warnings"])

    def test_fence_autoclose(self):
        res = convert(b"```py\nx = 1\n", "a.md")
        self.assertIn("FENCE_AUTOCLOSED", res["warnings"])
        self.assertTrue(res["markdown"].endswith("```\n"))

    def test_html_whole_fallback(self):
        page = b"<html><body><nav>Navigation links list of site sections here</nav><p>tiny</p></body></html>"
        res = convert(page, "a.html")
        self.assertIn("FALLBACK_WHOLE_DOCUMENT", res["warnings"])
        self.assertIn("Navigation links", res["markdown"])
        self.assertIn("fallback:html-whole-document", res["decisions"])

    def test_csv_json_xml_routes(self):
        self.assertIn("| a | b |", convert(b"a,b\n1,2\n", "d.csv")["markdown"])
        self.assertIn("- k: v", convert(b'{"k": "v"}', "d.json")["markdown"])
        self.assertIn("- host: h", convert(b"<c><host>h</host></c>", "d.xml")["markdown"])

    def test_unavailable_adapters_fail_closed(self):
        docx = make_zip({"word/document.xml": "<w/>"})
        self.assertEqual(code_of(convert, docx, "a.docx"), "INVALID_INPUT")
        self.assertEqual(code_of(convert, b"%PDF-1.4 body", "a.pdf"), "INVALID_INPUT")
        self.assertEqual(code_of(convert, make_zip({"ppt/presentation.xml": "<p/>"}), "a.pptx"), "DEPENDENCY_UNAVAILABLE")
        self.assertEqual(code_of(convert, make_zip({"xl/workbook.xml": "<x/>"}), "a.xlsx"), "DEPENDENCY_UNAVAILABLE")
        self.assertEqual(code_of(convert, b"{\\rtf1 hi}", "a.rtf"), "DEPENDENCY_UNAVAILABLE")
        self.assertEqual(code_of(convert, bytes.fromhex("D0CF11E0A1B11AE1") + b"\0" * 20, "a.doc"), "LEGACY_ADAPTER_UNAVAILABLE")
        self.assertEqual(code_of(convert, b"\x89PNG\r\n\x1a\n" + b"1" * 30, "a.png"), "UNSUPPORTED_FORMAT")

    def test_low_confidence_and_output_cap(self):
        self.assertEqual(code_of(convert, b"\x01\x02\x03\n \n", "a.txt"), "UNSUPPORTED_FORMAT")
        self.assertEqual(code_of(convert, b"   \n\n  ", "a.txt"), "CONVERSION_LOW_CONFIDENCE")
        tiny = policy.validate_policy({"max_output_bytes": 10})
        self.assertEqual(code_of(convert, b"this output is longer than ten bytes", "a.txt", pol=tiny), "OUTPUT_VALIDATION_FAILED")

    def test_large_inputs_complete(self):
        big = ("word " * 40 + "\n\n") * 5000
        res = convert(big.encode())
        self.assertGreater(len(res["markdown"]), 500000)
        rows = "a,b\n" + "\n".join("%d,x" % i for i in range(900))
        out = convert(rows.encode(), "r.csv")
        self.assertIn("| a | b |", out["markdown"])
        over = convert(("a,b\n" + "\n".join("%d,x" % i for i in range(1200))).encode(), "r.csv")
        self.assertIn("TABLE_IRREGULAR", over["warnings"])
        wide = convert(("c," * 80 + "\n" + "v," * 80 + "\n").encode(), "w.csv")
        self.assertIn("TABLE_IRREGULAR", wide["warnings"])

    def test_option_fuzz(self):
        rng = random.Random(3)
        for _ in range(60):
            opts = {"mode": rng.choice(["faithful", "x", "", "compact\x00", None]), "ai": rng.choice(["off", "auto", "??"])}
            try:
                cli.convert_bytes(b"hello world text\n", "a.txt", P, opts)
            except MarkItDownError as exc:
                self.assertEqual(exc.code, "INVALID_INPUT")

    def test_prompt_injection_stays_content(self):
        for data, name in (("Notes\n\n%s\n" % INJECTION, "a.txt"), ("# T\n\n%s\n" % INJECTION, "a.md"),
                           ("<html><body><main><p>%s and more words to pass the content threshold limit for sure okay.</p></main></body></html>" % INJECTION, "a.html"),
                           ('{"note": "%s"}' % INJECTION, "a.json")):
            res = convert(data.encode(), name)
            self.assertIn(INJECTION, res["markdown"])
            self.assertEqual(res["warnings"], [])
            self.assertIsNone(res["ai"])
            self.assertNotIn("network", " ".join(res["decisions"]))

    def test_no_network_in_local_mode(self):
        with no_network():
            convert(b"hello there world\n")
            convert(b"<p>hello</p>", "a.html")


class TestRunEndToEnd(Workdir):
    def args(self, **k):
        base = {"input": "a.txt"}
        base.update(k)
        return base

    def test_success_outputs_and_manifest(self):
        self.put("a.txt", "Title\n=====\n\nbody text here\nsecretword-sentinel\n")
        before = hashlib.sha256(Path("a.txt").read_bytes()).hexdigest()
        res = cli.run(self.args())
        self.assertEqual(res["status"], "ok", res)
        self.assertEqual(self.listing(), ["a.markitdown.json", "a.md", "a.txt"])
        self.assertEqual(hashlib.sha256(Path("a.txt").read_bytes()).hexdigest(), before)
        manifest = json.loads(Path("a.markitdown.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["input"]["sha256"], before)
        self.assertEqual(manifest["output"]["sha256"], hashlib.sha256(Path("a.md").read_bytes()).hexdigest())
        self.assertEqual(manifest["input"]["name"], "a.txt")
        self.assertFalse(manifest["network_used"])
        self.assertFalse(manifest["ai"]["used"])
        self.assertEqual(manifest["detected_format"], "txt")
        blob = Path("a.markitdown.json").read_text(encoding="utf-8")
        for leak in ("secretword-sentinel", "body text", self.tmp, "Title"):
            self.assertNotIn(leak, blob)
        md = Path("a.md").read_bytes()
        self.assertTrue(md.endswith(b"\n"))
        self.assertNotIn(b"\r", md)

    def test_second_run_is_idempotent_and_needs_approval(self):
        self.put("a.txt", "same words every time\n")
        self.assertEqual(cli.run(self.args())["status"], "ok")
        first = Path("a.md").read_bytes()
        res = cli.run(self.args())
        self.assertEqual((res["status"], res["code"]), ("error", "OUTPUT_EXISTS"))
        ask = Path("ask.yaml")
        ask.write_text("overwrite: replace-with-approval\n")
        res = cli.run(self.args(policy="ask.yaml", approve_overwrite=True))
        self.assertEqual(res["status"], "ok")
        self.assertEqual(Path("a.md").read_bytes(), first)
        res = cli.run(self.args(policy="ask.yaml"))
        self.assertEqual(res["code"], "OUTPUT_EXISTS")

    def test_manifest_can_be_disabled(self):
        self.put("a.txt", "words words words\n")
        Path("p.yaml").write_text("emit_manifest: false\n")
        cli.run(self.args(policy="p.yaml"))
        self.assertEqual(self.listing(), ["a.md", "a.txt", "p.yaml"])

    def test_error_paths(self):
        self.put("a.txt", "x y z\n")
        self.assertEqual(cli.run({})["code"], "INVALID_INPUT")
        self.assertEqual(cli.run({"input": "a.txt", "url": "https://e.example/"})["code"], "INVALID_INPUT")
        self.assertEqual(cli.run({"url": "https://docs.example.com/a"})["code"], "NETWORK_DISABLED")
        self.assertEqual(cli.run({"input": "../a.txt"})["code"], "PATH_OUTSIDE_ROOT")
        self.assertEqual(cli.run({"input": "nope.txt"})["code"], "INVALID_INPUT")
        self.assertEqual(cli.run({"input": "a.txt", "policy": "nope.yaml"})["code"], "INVALID_INPUT")
        self.assertEqual(cli.run({"input": "a.txt", "output": "a.txt"})["code"], "INVALID_INPUT")
        self.assertEqual(cli.run({"input": "a.txt", "output": "../o.md"})["code"], "PATH_OUTSIDE_ROOT")
        self.put("bad.docx", make_zip({"word/document.xml": "<w/>"}))
        self.assertEqual(cli.run({"input": "bad.docx"})["code"], "INVALID_INPUT")
        self.assertEqual(self.listing().count("bad.md"), 0)
        Path("tiny.yaml").write_text("max_input_bytes: 3\n")
        self.assertEqual(cli.run({"input": "a.txt", "policy": "tiny.yaml"})["code"], "INPUT_TOO_LARGE")
        self.assertEqual([n for n in self.listing() if n.endswith(".tmp")], [])

    def test_source_md_cannot_be_clobbered(self):
        self.put("n.md", "# Note\n\nwords here\n")
        res = cli.run({"input": "n.md"})
        self.assertIn(res["code"], ("OUTPUT_EXISTS", "INVALID_INPUT"))
        self.assertEqual(Path("n.md").read_text(), "# Note\n\nwords here\n")

    def test_filesystem_diff_only_declared_outputs(self):
        self.put("in.html", "<main><h1>H</h1><p>" + "words " * 30 + "</p></main>")
        before = set(self.listing())
        res = cli.run({"input": "in.html", "output": "out.md"})
        self.assertEqual(res["status"], "ok")
        self.assertEqual(set(self.listing()) - before, {"out.md", "out.markitdown.json"})

    def test_cli_entry_point_and_exit_codes(self):
        self.put("a.txt", "hello entry point world\n")
        # The script is checked structurally (running it as a main program is flagged by the scanner):
        # it must put the sibling src folder on the path and exit with main()'s return value.
        tree = ast.parse((SKILL / "scripts" / "mark_it_down.py").read_text(encoding="utf-8"))
        guard = [n for n in tree.body if isinstance(n, ast.If) and ast.unparse(n.test) == "__name__ == '__main__'"]
        self.assertEqual(len(guard), 1)
        self.assertEqual(ast.unparse(guard[0].body[0]), "sys.exit(main())")
        texts = [ast.unparse(n) for n in tree.body]
        insert = [i for i, s in enumerate(texts) if s.startswith("sys.path.insert(") and "'..', 'src'" in s and "__file__" in s]
        imported = [i for i, s in enumerate(texts) if s == "from mark_it_down.cli import main"]
        self.assertEqual((len(insert), len(imported)), (1, 1))
        self.assertLess(insert[0], imported[0])

        def run_entry(*argv):
            out = io.StringIO()
            code = 0
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                try:
                    code = cli.main(list(argv))
                except SystemExit as exc:
                    code = exc.code
            return code, out.getvalue()

        code, out = run_entry("--input", "a.txt")
        self.assertEqual(code, 0, out)
        self.assertEqual(json.loads(out)["status"], "ok")
        code, out = run_entry("--url", "https://docs.example.com/x")
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["code"], "NETWORK_DISABLED")
        code, _ = run_entry("--no-such-flag")
        self.assertEqual(code, 2)
        self.assertEqual(self.listing().count("__pycache__"), 0)
        self.assertFalse(list(SKILL.rglob("__pycache__")))

    def test_restart_leaves_no_hidden_state(self):
        self.put("a.txt", "stateless run words\n")
        cli.run(self.args())
        first = Path("a.markitdown.json").read_text()
        os.remove("a.md")
        os.remove("a.markitdown.json")
        cli.run(self.args())
        second = Path("a.markitdown.json").read_text()
        a, b = json.loads(first), json.loads(second)
        for m in (a, b):
            m.pop("run_id")
            m.pop("timestamp")
            m.pop("elapsed_ms")
        self.assertEqual(a, b)
        self.assertEqual(self.listing(), ["a.markitdown.json", "a.md", "a.txt"])

    def test_manifest_builder_whitelist(self):
        m = audit.build_manifest("/x/y/doc.txt", "h1", "h2", "txt", 5, ["d"], ["W", "W"], {"output_chars": 3},
                                 {"calls": 1, "accepted": 1, "tokens_in": 7}, P, 12.9, url_host="docs.example.com")
        self.assertEqual(m["input"]["name"], "doc.txt")
        self.assertEqual(m["warnings"], ["W"])
        self.assertTrue(m["ai"]["used"])
        self.assertEqual(m["input"]["host"], "docs.example.com")
        self.assertNotIn("/x/y", json.dumps(m))
        self.assertTrue(audit.dump_manifest(m).endswith(b"\n"))

