"""Orchestration: validate, sniff, route, serialize, gate, optionally repair, commit atomically."""

import argparse
import hashlib
import json
import sys
import time

from . import audit, fetch, paths
from .adapters import docx as docx_adapter, html as html_adapter, pdf as pdf_adapter, legacy_office, markitdown_local, structured, text as text_adapter
from .limits import WorkBudget
from .models import Document, MarkItDownError
from .normalize import clean_text, normalize_markdown, serialize, split_blocks
from .policy import load_policy
from .quality import block_defects, close_open_fences, compute_signals, evaluate, require_valid
from .repair import apply_repairs
from .sniff import LOCAL_KINDS, sniff

MODES = ("faithful", "compact", "knowledge-base")
AI_MODES = ("off", "auto", "force-repair")


def _render_html(source, policy, mode, opts, base_url, from_url, budget):
    q = policy["quality"]
    kw = dict(base_url=base_url, allow_http=not policy["network"]["https_only"], include_images=opts.get("include_images", False), budget=budget)
    doc, stats = html_adapter.convert_html(source, whole=False, **kw)
    md = serialize(doc, mode, q["max_table_columns"], q["max_table_rows"])
    decisions = ["adapter:builtin-html-main"]
    if len(md.strip()) < policy["min_main_content_chars"]:
        doc2, stats2 = html_adapter.convert_html(source, whole=True, **kw)
        md2 = serialize(doc2, mode, q["max_table_columns"], q["max_table_rows"])
        if len(md2.strip()) > len(md.strip()):
            doc, stats, md = doc2, stats2, md2
            doc.warn("FALLBACK_WHOLE_DOCUMENT")
            decisions.append("fallback:html-whole-document")
    if from_url and len(md.strip()) < policy["min_main_content_chars"] and stats["script_count"] > 0:
        raise MarkItDownError("DYNAMIC_PAGE_UNSUPPORTED", "Page needs JavaScript rendering, which is out of scope.")
    return md, doc, decisions


def convert_bytes(data, filename, policy, opts=None, base_url=None, from_url=False, repair_fn=None, model_id=""):
    """Convert already-read bytes. Returns a result dict; raises MarkItDownError on any refusal."""
    try:
        return _convert_bytes(data, filename, policy, opts, base_url, from_url, repair_fn, model_id)
    except (RecursionError, OverflowError):
        raise MarkItDownError("INVALID_INPUT", "Input is malformed or nested beyond safe limits.")


def _convert_bytes(data, filename, policy, opts, base_url, from_url, repair_fn, model_id):
    opts = opts or {}
    mode = opts.get("mode", "faithful")
    ai = opts.get("ai", "off")
    if mode not in MODES or ai not in AI_MODES:
        raise MarkItDownError("INVALID_INPUT", "Unknown mode or ai option.")
    budget = WorkBudget.from_policy(policy)
    sn = sniff(data, filename, policy, opts.get("encoding"))
    doc = Document(warnings=list(sn.warnings))
    decisions = ["sniff:" + sn.kind]
    if from_url and sn.kind not in ("html", "txt"):
        raise MarkItDownError("UNSUPPORTED_FORMAT", "Remote content is not HTML or text.")
    q = policy["quality"]
    source_for_coverage = None
    if sn.kind in LOCAL_KINDS:
        counters = {}
        source = clean_text(sn.text, counters)
        if counters.get("chars_removed"):
            doc.warn("CONTROL_CHARS_REMOVED")
        if sn.kind == "txt":
            text_adapter.convert_txt(source, doc, budget)
            md = serialize(doc, mode, q["max_table_columns"], q["max_table_rows"])
            source_for_coverage = source
            decisions.append("adapter:builtin-text")
        elif sn.kind == "md":
            md, doc = text_adapter.convert_md(source, not policy["network"]["https_only"], opts.get("preserve_comments", False), doc, budget)
            decisions.append("adapter:builtin-markdown")
        elif sn.kind == "html":
            md, hdoc, extra = _render_html(source, policy, mode, opts, base_url, from_url, budget)
            for w in hdoc.warnings:
                doc.warn(w)
            decisions += extra
        else:
            {"csv": structured.convert_csv, "json": structured.convert_json, "xml": structured.convert_xml}[sn.kind](source, doc, budget)
            md = serialize(doc, mode, q["max_table_columns"], q["max_table_rows"])
            decisions.append("adapter:builtin-" + sn.kind)
    elif sn.kind == "legacy_office":
        legacy_office.convert(sn.kind, data)
    elif sn.kind in ("docx", "pdf"):
        convert_native = docx_adapter.convert_docx if sn.kind == "docx" else pdf_adapter.convert_pdf
        doc, notes = convert_native(data, policy, opts, doc, budget)
        md = clean_text(serialize(doc, mode, q["max_table_columns"], q["max_table_rows"]))
        decisions += ["adapter:builtin-" + sn.kind] + notes
    else:
        markitdown_local.convert(sn.kind, data, opts)
    budget.tick(len(md) // 2 + 1)
    budget.check()
    md, fixed = close_open_fences(md)
    if fixed:
        doc.warn("FENCE_AUTOCLOSED")
    md = normalize_markdown(md)
    blocks = split_blocks(md)
    defects = block_defects(blocks)
    signals = compute_signals(md, source_for_coverage)
    verdict = evaluate(signals, defects, q, source_nonempty=bool(data))
    if verdict["status"] == "fail":
        raise MarkItDownError("CONVERSION_LOW_CONFIDENCE", "Quality gate failed: " + verdict["fail_reason"])
    ai_report = None
    if verdict["status"] == "repair":
        if ai == "off":
            for d in verdict["defects"]:
                doc.warn("UNREPAIRED_" + d["code"])
            decisions.append("ai:off")
        else:
            if not policy["ai"]["enabled"] or repair_fn is None:
                raise MarkItDownError("AI_NOT_APPROVED", "AI repair is needed but not approved by policy.")
            md, ai_report = apply_repairs(md, [(d["block"], d["code"]) for d in verdict["defects"]], repair_fn, policy, model_id)
            md = normalize_markdown(md)
            for w in ai_report["warnings"]:
                doc.warn(w)
            remaining = block_defects(split_blocks(md))
            for _, code in remaining:
                doc.warn("UNREPAIRED_" + code)
            decisions.append("ai:bounded-repair")
            signals = compute_signals(md, source_for_coverage)
    else:
        decisions.append("ai:not-needed")
    budget.check()
    require_valid(md, policy["max_output_bytes"])
    return {"markdown": md, "kind": sn.kind, "warnings": doc.warnings + verdict["warnings"], "decisions": decisions,
            "signals": signals, "ai": ai_report}


def convert_url_bytes(body, final_url, content_type, policy, opts=None, repair_fn=None):
    """Convert page bytes that a separately approved transport already fetched and validated."""
    fetch.parse_url(final_url, policy)
    fetch.validate_response(200, {"content-type": content_type}, len(body), policy)
    return convert_bytes(body, "", policy, opts, base_url=final_url, from_url=True, repair_fn=repair_fn)


def run(args, repair_fn=None):
    """Full pipeline for one request dict. Never raises; returns a status dict."""
    started = time.monotonic()
    try:
        policy = load_policy(args.get("policy"))
        if bool(args.get("input")) == bool(args.get("url")):
            raise MarkItDownError("INVALID_INPUT", "Provide exactly one of input or url.")
        if args.get("url"):
            # fetch_url() always raises (NETWORK_DISABLED, or a URL validation code when network is enabled)
            # and opens no connection, so the code below this call is never reached for a URL and network_used stays False.
            fetch.fetch_url(args["url"], policy)
        full, data, digest = paths.read_input(args["input"], policy["allowed_input_roots"], policy["max_input_bytes"])
        res = convert_bytes(data, full, policy, args, repair_fn=repair_fn)
        out = args.get("output") or paths.default_output_path(full)
        md_bytes = res["markdown"].encode("utf-8")
        manifest = audit.build_manifest(full, digest, hashlib.sha256(md_bytes).hexdigest(), res["kind"], len(data),
                                        res["decisions"], res["warnings"], res["signals"], res["ai"], policy,
                                        (time.monotonic() - started) * 1000)
        items = [(out, md_bytes)]
        if policy["emit_manifest"]:
            items.append((paths.manifest_path_for(out), audit.dump_manifest(manifest)))
        written = paths.commit_outputs(items, policy["allowed_output_roots"], policy["overwrite"],
                                       bool(args.get("approve_overwrite")), source_full=full)
        return {"status": "ok", "outputs": written, "warnings": sorted(set(res["warnings"])), "ai_used": bool(res["ai"]),
                "network_used": False, "format": res["kind"]}
    except MarkItDownError as exc:
        return {"status": "error", **exc.as_dict()}
    except Exception:
        return {"status": "error", **MarkItDownError("INTERNAL_ERROR", "Unexpected internal error.").as_dict()}


def main(argv=None):
    p = argparse.ArgumentParser(prog="mark_it_down", description="Deterministic local document to Markdown conversion.")
    p.add_argument("--input")
    p.add_argument("--url")
    p.add_argument("--output")
    p.add_argument("--mode", default="faithful", choices=MODES)
    p.add_argument("--ai", default="off", choices=AI_MODES)
    p.add_argument("--policy")
    p.add_argument("--encoding")
    p.add_argument("--ocr")
    p.add_argument("--include-images", action="store_true", dest="include_images")
    p.add_argument("--preserve-comments", action="store_true", dest="preserve_comments")
    p.add_argument("--approve-overwrite", action="store_true", dest="approve_overwrite")
    ns = p.parse_args(argv)
    result = run(vars(ns))
    sys.stdout.write(json.dumps(result, indent=2) + "\n")
    return 0 if result["status"] == "ok" else 1
