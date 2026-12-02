"""Deterministic quality signals, the pass/repair/fail gate, and the output lint."""

import re

from .models import MarkItDownError
from .normalize import _FENCE, count_blocked, split_blocks

_WORD = re.compile(r"[a-z0-9\u00c0-\uffff]+")
_DELIM_ROW = re.compile(r"^\s*\|?\s*:?-+:?\s*(\|\s*:?-+:?\s*)*\|?\s*$")


def _cols(line):
    body = line.strip()
    body = re.sub(r"\\\|", "", body)
    if body.startswith("|"):
        body = body[1:]
    if body.endswith("|"):
        body = body[:-1]
    return body.count("|") + 1


def block_defects(blocks):
    """Return [(block_index, defect_code)] for bounded, individually repairable defects."""
    found = []
    for i, block in enumerate(blocks):
        lines = block.split("\n")
        if len(lines) >= 2 and lines[0].lstrip().startswith("|") and not _FENCE.match(lines[0]):
            if not _DELIM_ROW.match(lines[1]):
                found.append((i, "TABLE_DELIMITER_INVALID"))
            elif len({_cols(ln) for ln in lines if ln.strip()}) > 1:
                found.append((i, "TABLE_NOT_RECTANGULAR"))
    return found


def close_open_fences(md):
    """Deterministically close an unterminated fence. Returns (text, changed)."""
    in_fence, char, size = False, "", 0
    for line in md.split("\n"):
        m = _FENCE.match(line)
        if not m:
            continue
        tok = m.group(1)
        if not in_fence:
            in_fence, char, size = True, tok[0], len(tok)
        elif tok[0] == char and len(tok) >= size and line.strip() == tok:
            in_fence = False
    if in_fence:
        return md.rstrip("\n") + "\n" + char * size + "\n", True
    return md, False


def _words(text):
    return _WORD.findall(text.lower())


def coverage(source_text, output_text, k=3):
    src, out = _words(source_text), _words(output_text)
    if not src:
        return 1.0
    if len(src) < k:
        return len(set(src) & set(out)) / len(set(src))
    shingles = lambda w: {tuple(w[i:i + k]) for i in range(len(w) - k + 1)}
    s, o = shingles(src), shingles(out)
    return len(s & o) / len(s) if s else 1.0


def compute_signals(md, source_text=None):
    lines = md.split("\n")
    nonblank = [ln for ln in lines if ln.strip()]
    in_fence, jumps, last, fence_char = False, 0, 0, ""
    links_bad, blank_run, max_blank, run = 0, 0, 0, 0
    for ln in lines:
        m = _FENCE.match(ln)
        if m:
            in_fence = not in_fence
        if in_fence:
            continue
        h = re.match(r"^(#{1,6})\s", ln)
        if h:
            lvl = len(h.group(1))
            if last and lvl > last + 1:
                jumps += 1
            last = lvl
        run = run + 1 if not ln.strip() else 0
        max_blank = max(max_blank, run)
    links_bad = count_blocked(md)
    blocks = split_blocks(md)
    dup = 0
    seen = set()
    for b in blocks:
        if b in seen and len(b) > 20:
            dup += 1
        seen.add(b)
    chars = len(md)
    return {
        "output_chars": chars,
        "blocks": len(blocks),
        "replacement_char_ratio": round(md.count("\ufffd") / chars, 6) if chars else 0.0,
        "single_char_line_ratio": round(sum(1 for ln in nonblank if len(ln.strip()) <= 1) / len(nonblank), 4) if len(nonblank) >= 10 else 0.0,
        "heading_level_jumps": jumps,
        "invalid_links": links_bad,
        "duplicate_block_ratio": round(dup / len(blocks), 4) if blocks else 0.0,
        "max_consecutive_blank_lines": max_blank,
        "text_coverage": round(coverage(source_text, md), 4) if source_text else None,
    }


def evaluate(signals, defects, thresholds, source_nonempty=True):
    """Return {"status": pass|repair|fail, "defects": [...], "warnings": [...], "fail_reason": code}."""
    warnings, fail = [], None
    if source_nonempty and signals["output_chars"] == 0:
        fail = "EMPTY_OUTPUT"
    elif signals["replacement_char_ratio"] > thresholds["max_replacement_char_ratio"]:
        fail = "REPLACEMENT_CHARS"
    elif signals["text_coverage"] is not None and signals["text_coverage"] < thresholds["min_text_coverage"]:
        fail = "LOW_TEXT_COVERAGE"
    if signals["single_char_line_ratio"] > thresholds["max_single_char_line_ratio"]:
        warnings.append("SINGLE_CHAR_LINES")
    if signals["heading_level_jumps"]:
        warnings.append("HEADING_LEVEL_JUMP")
    if signals["invalid_links"]:
        warnings.append("INVALID_LINK")
    if signals["duplicate_block_ratio"] > thresholds["max_duplicate_block_ratio"]:
        warnings.append("DUPLICATE_BLOCKS")
    status = "fail" if fail else ("repair" if defects else "pass")
    return {"status": status, "defects": [{"block": i, "code": c} for i, c in defects],
            "warnings": warnings, "fail_reason": fail}


def lint_markdown(md, max_bytes):
    """Final output checks. Returns a list of problem codes; empty means valid."""
    problems = []
    raw = md.encode("utf-8", errors="strict")
    if len(raw) > max_bytes:
        problems.append("OUTPUT_TOO_LARGE")
    if "\r" in md:
        problems.append("CRLF_PRESENT")
    if md and not md.endswith("\n"):
        problems.append("NO_FINAL_NEWLINE")
    if re.search("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", md):
        problems.append("CONTROL_CHARS")
    if close_open_fences(md)[1]:
        problems.append("UNCLOSED_FENCE")
    if "\n\n\n\n" in md:
        problems.append("EXCESS_BLANK_LINES")
    if count_blocked(md):
        problems.append("UNSAFE_LINK")
    return sorted(set(problems))


def require_valid(md, max_bytes):
    problems = lint_markdown(md, max_bytes)
    if problems:
        raise MarkItDownError("OUTPUT_VALIDATION_FAILED", "Output failed validation: " + ",".join(problems))
