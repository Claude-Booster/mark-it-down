"""Canonical Markdown rules: Unicode/control cleanup, idempotent normalization, link safety, serializer."""

import re
import unicodedata

from . import linksafe, urlparts

SAFE_SCHEMES = ("https", "mailto")
TRACKING_PARAMS = ("fbclid", "gclid", "mc_eid", "msclkid")
_CONTROL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_BIDI_ZW = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]")
_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
_INLINE_LINK = re.compile(r"(!?)\[([^\]\n]{0,500})\]\(([^)\s]{0,2000})(?:\s+\"[^\"\n]*\")?\)")


def clean_text(s, counters=None):
    """NFC-normalize, unify newlines, drop forbidden control and invisible direction characters."""
    s = s.replace("\r\n", "\n").replace("\r", "\n")
    s = unicodedata.normalize("NFC", s)
    cleaned = _CONTROL.sub("", s)
    cleaned = _BIDI_ZW.sub("", cleaned)
    if counters is not None:
        counters["chars_removed"] = counters.get("chars_removed", 0) + (len(s) - len(cleaned))
    return cleaned


def fence_for(text):
    longest = max([len(m) for m in re.findall(r"`+", text)] + [0])
    return "`" * max(3, longest + 1)


def safe_url(url, allow_http=False, strip_tracking=False, base=None):
    """Return a safe URL/relative reference or None when the scheme is executable or data-bearing."""
    url = (url or "").strip()
    if not url or any(ord(c) < 32 or c in " \\" for c in url) or len(url) > 2000:
        return None
    parts = urlparts.split(url)
    scheme = parts.scheme
    if scheme:
        allowed = SAFE_SCHEMES + (("http",) if allow_http else ())
        if scheme not in allowed:
            return None
        if scheme == "mailto":
            return url
    elif url.startswith("//"):
        return None
    elif ":" in url.split("/", 1)[0]:
        return None
    if base is not None and not scheme:
        url = urlparts.join(base, url)
        parts = urlparts.split(url)
        if parts.scheme not in ("https", "http") or (parts.scheme == "http" and not allow_http):
            return None
    if strip_tracking and parts.query:
        query = urlparts.drop_query_params(parts.query, lambda k: k.startswith("utm_") or k in TRACKING_PARAMS)
        url = urlparts.unsplit(parts._replace(query=query))
    return url


def _strip_between(s, start, end):
    out, i = [], 0
    while True:
        j = s.find(start, i)
        if j < 0:
            out.append(s[i:])
            return "".join(out), len(out) > 1
        k = s.find(end, j + len(start))
        out.append(s[i:j])
        if k < 0:
            return "".join(out), True
        i = k + len(end)


def sanitize_markdown_source(md, allow_http=False, keep_comments=False, doc=None, budget=None):
    """Remove active content from Markdown input: comments, script/style blocks, unsafe link schemes."""
    if not keep_comments:
        md, hit = _strip_between(md, "<!--", "-->")
        if hit and doc is not None:
            doc.warn("COMMENT_REMOVED")
    low = md.lower()
    for tag in ("script", "style"):
        if "<" + tag in low:
            md, _ = _strip_between_ci(md, "<" + tag, "</" + tag + ">")
            low = md.lower()
            if doc is not None:
                doc.warn("ACTIVE_CONTENT_REMOVED")

    counters = {}
    ok = lambda u: safe_url(u, allow_http=allow_http) is not None
    def work(seg):
        if budget is not None:
            budget.tick(len(seg) // 4 + 1)
        return linksafe.sanitize_text(seg, ok, counters)

    md = map_unfenced(md, work)
    if doc is not None:
        if counters.get("blocked"):
            doc.warn("UNSAFE_LINK_REMOVED")
        if counters.get("html"):
            doc.warn("HTML_REMOVED")
    return md


def map_unfenced(md, fn):
    """Apply fn to every run of lines outside fenced code, leaving fences verbatim."""
    out, buf, in_fence, fc, fl = [], [], False, "", 0

    def flush():
        if buf:
            out.append(fn("\n".join(buf)))
            buf.clear()

    for line in md.split("\n"):
        m = _FENCE.match(line)
        if in_fence:
            out.append(line)
            if m and m.group(1)[0] == fc and len(m.group(1)) >= fl and line.strip() == m.group(1):
                in_fence = False
        elif m:
            flush()
            in_fence, fc, fl = True, m.group(1)[0], len(m.group(1))
            out.append(line)
        else:
            buf.append(line)
    flush()
    return "\n".join(out)


def count_blocked(md, allow_http=True):
    """Count blocked links, reference definitions, autolinks and raw HTML tags left in Markdown."""
    counters = {}
    ok = lambda u: safe_url(u, allow_http=allow_http) is not None
    map_unfenced(md, lambda seg: linksafe.sanitize_text(seg, ok, counters))
    return counters.get("blocked", 0) + counters.get("html", 0)


escape_text = linksafe.escape_text


def md_dest(url):
    """Percent-encode characters that could end a Markdown destination early."""
    return re.sub(r"[()<>\[\]\\]", lambda m: "%%%02X" % ord(m.group()), url)

def _strip_between_ci(s, start, end):
    low, out, i = s.lower(), [], 0
    while True:
        j = low.find(start, i)
        if j < 0:
            out.append(s[i:])
            return "".join(out), len(out) > 1
        k = low.find(end, j + len(start))
        out.append(s[i:j])
        if k < 0:
            return "".join(out), True
        i = k + len(end)


def normalize_markdown(md):
    """Idempotent whitespace normalization that leaves fenced code untouched."""
    md = md.replace("\r\n", "\n").replace("\r", "\n")
    lines = md.split("\n")
    out, in_fence, fence_char, fence_len, blanks = [], False, "", 0, 0
    for i, line in enumerate(lines):
        m = _FENCE.match(line)
        if in_fence:
            out.append(line)
            if m and m.group(1)[0] == fence_char and len(m.group(1)) >= fence_len and line.strip() == m.group(1):
                in_fence = False
            continue
        if m:
            in_fence, fence_char, fence_len = True, m.group(1)[0], len(m.group(1))
            blanks = 0
            out.append(line.rstrip())
            continue
        hard_break = line.endswith("  ") and line.strip() != "" and i + 1 < len(lines) and lines[i + 1].strip() != ""
        stripped = line.rstrip()
        if stripped == "":
            blanks += 1
            if blanks > 1:
                continue
            out.append("")
            continue
        blanks = 0
        out.append(stripped + ("  " if hard_break else ""))
    text = "\n".join(out).strip("\n")
    return text + "\n" if text else ""


def split_blocks(md):
    """Split Markdown into blocks on blank lines, never inside a fence. Returns a list of strings."""
    blocks, cur, in_fence, fence_char, fence_len = [], [], False, "", 0
    for line in md.split("\n"):
        m = _FENCE.match(line)
        if in_fence:
            cur.append(line)
            if m and m.group(1)[0] == fence_char and len(m.group(1)) >= fence_len and line.strip() == m.group(1):
                in_fence = False
            continue
        if m:
            in_fence, fence_char, fence_len = True, m.group(1)[0], len(m.group(1))
            cur.append(line)
        elif line.strip() == "":
            if cur:
                blocks.append("\n".join(cur))
                cur = []
        else:
            cur.append(line)
    if cur:
        blocks.append("\n".join(cur))
    return blocks


def _cell(text):
    return re.sub(r"\s+", " ", text.replace("|", "\\|")).strip()


def render_block(block, doc, max_cols=50, max_rows=1000):
    k = block.kind
    if k == "heading":
        return "#" * max(1, min(6, block.level)) + " " + re.sub(r"\s+", " ", block.text).strip()
    if k == "paragraph":
        return block.text.strip()
    if k == "quote":
        return "\n".join("> " + ln if ln.strip() else ">" for ln in block.text.strip().split("\n"))
    if k == "rule":
        return "---"
    if k == "code":
        fence = fence_for(block.text)
        lang = block.lang if re.fullmatch(r"[A-Za-z0-9_+.-]{1,30}", block.lang or "") else ""
        return fence + lang + "\n" + block.text.rstrip("\n") + "\n" + fence
    if k == "list":
        lines, counters = [], {}
        for depth, ordered, text in block.items:
            marker = "1." if ordered else "-"
            lines.append(" " * (4 * depth) + marker + " " + re.sub(r"\s+", " ", text).strip())
            counters[depth] = 1
        return "\n".join(lines)
    if k == "table":
        rows = block.rows
        width = max((len(r) for r in rows), default=0)
        rect = rows and block.lang != "labeled" and all(len(r) == width for r in rows)
        if rect and 0 < width <= max_cols and len(rows) <= max_rows:
            head = "| " + " | ".join(_cell(c) for c in rows[0]) + " |"
            sep = "| " + " | ".join("---" for _ in rows[0]) + " |"
            body = ["| " + " | ".join(_cell(c) for c in r) + " |" for r in rows[1:]]
            return "\n".join([head, sep] + body)
        doc.warn("TABLE_IRREGULAR")
        names = [_cell(c) for c in rows[0]] if rows else []
        lines = []
        for n, r in enumerate(rows[1:], 1):
            pairs = []
            for i, c in enumerate(r):
                label = names[i] if i < len(names) and names[i] else "Column " + str(i + 1)
                pairs.append(label + ": " + _cell(c))
            lines.append("- Row " + str(n) + " (" + "; ".join(pairs) + ")")
        return "\n".join(lines) if lines else ""
    return ""


def serialize(doc, mode="faithful", max_cols=50, max_rows=1000):
    """Serialize a Document to canonical Markdown. Returns the text (LF, final newline)."""
    rendered = []
    prev = None
    for block in doc.blocks:
        if mode == "compact" and block.kind == "rule":
            continue
        text = render_block(block, doc, max_cols, max_rows)
        if not text:
            continue
        if mode == "compact" and text == prev:
            continue
        rendered.append(text)
        prev = text
    return normalize_markdown("\n\n".join(rendered))
