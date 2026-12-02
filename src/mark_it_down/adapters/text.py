"""TXT and Markdown adapters. Structure is inferred only from explicit, deterministic patterns."""

import re

from ..models import Block, Document
from ..normalize import escape_text, normalize_markdown, sanitize_markdown_source

_BULLET = re.compile(r"^(\s*)([-*+\u2022])\s+(\S.*)$")
_NUMBERED = re.compile(r"^(\s*)(\d{1,3})[.)]\s+(\S.*)$")
_SETEXT1 = re.compile(r"^={3,}\s*$")
_SETEXT2 = re.compile(r"^-{3,}\s*$")
_STRUCT_START = re.compile(r"^(#|>|\||\+\s|-\s|\*\s|\d+[.)]\s|`{3}|~{3}|---|===)")


def _escape_start(text):
    return "\\" + text if _STRUCT_START.match(text) else text


def convert_txt(text, doc=None, budget=None):
    doc = doc or Document()
    lines = text.split("\n")
    para, items = [], []

    def flush_para():
        if para:
            doc.blocks.append(Block("paragraph", text=_escape_start(escape_text(" ".join(s.strip() for s in para)))))
            para.clear()

    def flush_items():
        if items:
            doc.blocks.append(Block("list", items=list(items)))
            items.clear()

    i = 0
    while i < len(lines):
        if budget is not None:
            budget.tick()
        line = lines[i].rstrip()
        nxt = lines[i + 1].rstrip() if i + 1 < len(lines) else ""
        if not line.strip():
            flush_para()
            flush_items()
        elif not para and not items and line.strip() and (_SETEXT1.match(nxt) or _SETEXT2.match(nxt)) \
                and not _BULLET.match(line) and not _NUMBERED.match(line):
            doc.blocks.append(Block("heading", text=escape_text(line.strip()), level=1 if _SETEXT1.match(nxt) else 2, source="line:%d" % (i + 1)))
            i += 1
        elif _BULLET.match(line) or _NUMBERED.match(line):
            flush_para()
            m = _BULLET.match(line)
            ordered = m is None
            m = m or _NUMBERED.match(line)
            depth = min(len(m.group(1).replace("\t", "  ")) // 2, 6)
            items.append((depth, ordered, escape_text(m.group(3).strip())))
        elif items and line[:1] in (" ", "\t"):
            d, o, t = items[-1]
            items[-1] = (d, o, t + " " + escape_text(line.strip()))
        else:
            flush_items()
            para.append(line)
        i += 1
    flush_para()
    flush_items()
    return doc


def convert_md(text, allow_http=False, keep_comments=False, doc=None, budget=None):
    doc = doc or Document()
    cleaned = sanitize_markdown_source(text, allow_http=allow_http, keep_comments=keep_comments, doc=doc, budget=budget)
    return normalize_markdown(cleaned), doc
