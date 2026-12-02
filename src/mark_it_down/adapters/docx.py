"""Native DOCX adapter: zipfile plus xml.etree only. Guards run before any parsing."""

import io
import re
import xml.etree.ElementTree as ET
import zipfile

from ..limits import WorkBudget
from ..models import Block, MarkItDownError
from ..normalize import escape_text, md_dest, safe_url
from .text import _escape_start

W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
R = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}"
WP = "{http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing}"
REL = "{http://schemas.openxmlformats.org/package/2006/relationships}"
OLE_MAGIC = bytes.fromhex("D0CF11E0A1B11AE1")
MONO = ("courier", "consolas", "mono", "menlo")
_HEADING = re.compile(r"^heading\s*([1-6])$")
_ESC = re.compile(r"([\\*`<\[\]])|(?<![A-Za-z0-9])_|_(?![A-Za-z0-9])")
MAX_PART_BYTES = 200 * 1024 * 1024
MAX_NEST = 64
_NUM = re.compile(r"^[0-9]{1,4}$")


def _num(v):
    return int(v) if v is not None and _NUM.match(v) else None


def _fail(code, msg):
    raise MarkItDownError(code, msg)


def _open(data, policy):
    if not data.startswith(b"PK\x03\x04"):
        if data.startswith(OLE_MAGIC):
            _fail("ENCRYPTED_INPUT", "OLE-wrapped or encrypted Word input is not processed.")
        _fail("UNSUPPORTED_FORMAT", "Not a DOCX container.")
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        _fail("UNSUPPORTED_FORMAT", "DOCX container is corrupt.")
    infos = zf.infolist()
    if len(infos) > policy["max_container_members"]:
        _fail("INPUT_TOO_LARGE", "Container has too many members.")
    expanded = sum(i.file_size for i in infos)
    if expanded > policy["max_expanded_bytes"] or expanded > max(len(data), 1) * policy["max_expansion_ratio"]:
        _fail("INPUT_TOO_LARGE", "Container expansion limits exceeded.")
    for i in infos:
        n = i.filename
        parts = n.replace("\\", "/").split("/")
        if n.startswith("/") or "\\" in n or ".." in parts or "\x00" in n or (len(n) > 1 and n[1] == ":"):
            _fail("INVALID_INPUT", "Container has an unsafe member name.")
        if i.flag_bits & 0x1:
            _fail("ENCRYPTED_INPUT", "Container members are encrypted.")
    return zf


def _read(zf, name):
    try:
        info = zf.getinfo(name)
    except KeyError:
        return None
    if info.file_size > MAX_PART_BYTES:
        _fail("INPUT_TOO_LARGE", "A document part is too large.")
    try:
        with zf.open(info) as fh:
            raw = fh.read(MAX_PART_BYTES + 1)
    except (zipfile.BadZipFile, RuntimeError, OSError, EOFError):
        _fail("INVALID_INPUT", "A document part could not be read.")
    if len(raw) > MAX_PART_BYTES:
        _fail("INPUT_TOO_LARGE", "A document part is too large.")
    return raw


def _xml(raw):
    probe = raw
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        probe = raw.decode("utf-16", errors="replace").encode("utf-8", errors="replace")
    low = probe.lower()
    if b"<!doctype" in low or b"<!entity" in low:
        _fail("INVALID_INPUT", "XML with a DTD or entity declaration is rejected.")
    try:
        return ET.fromstring(raw)
    except (ET.ParseError, RecursionError):
        _fail("INVALID_INPUT", "A document part is not well-formed XML.")


def _on(el):
    """Boolean toggle element such as bold: present and not explicitly off."""
    return el is not None and el.get(W + "val", "true").lower() not in ("0", "false", "off", "none")


class _Ctx:
    def __init__(self, doc, styles, nums, rels, foot, end, budget):
        self.budget = budget
        self.doc, self.styles, self.nums, self.rels = doc, styles, nums, rels
        self.foot, self.end = foot, end
        self.labels = {}
        self.order = []
        self.items = []
        self.code = []
        self.title = False
        self.last_num = ""

    def label(self, kind, nid):
        src = self.foot if kind == "f" else self.end
        if nid not in src:
            return ""
        key = (kind, nid)
        if key not in self.labels:
            self.labels[key] = len(self.labels) + 1
            self.order.append(key)
        return "[^%d]" % self.labels[key]

    def flush(self):
        if self.items:
            self.doc.blocks.append(Block("list", items=self.items))
            self.items = []
        if self.code:
            self.doc.blocks.append(Block("code", text="\n".join(self.code)))
            self.code = []


def _styles(zf):
    raw = _read(zf, "word/styles.xml")
    out = {}
    if raw is None:
        return out
    for s in _xml(raw).iter(W + "style"):
        sid = s.get(W + "styleId", "")
        name = s.find(W + "name")
        based = s.find(W + "basedOn")
        outline = s.find(W + "pPr/" + W + "outlineLvl")
        out[sid] = (
            (name.get(W + "val", "") if name is not None else "").lower(),
            based.get(W + "val", "") if based is not None else "",
            _num(outline.get(W + "val")) if outline is not None else None,
        )
    return out


def _numbering(zf):
    raw = _read(zf, "word/numbering.xml")
    if raw is None:
        return {}
    root = _xml(raw)
    abstract = {}
    for a in root.iter(W + "abstractNum"):
        levels = {}
        for lvl in a.iter(W + "lvl"):
            fmt = lvl.find(W + "numFmt")
            levels[lvl.get(W + "ilvl", "0")] = fmt.get(W + "val", "decimal") if fmt is not None else "decimal"
        abstract[a.get(W + "abstractNumId", "")] = levels
    nums = {}
    for n in root.iter(W + "num"):
        ref = n.find(W + "abstractNumId")
        if ref is not None:
            nums[n.get(W + "numId", "")] = abstract.get(ref.get(W + "val", ""), {})
    return nums


def _rels(zf):
    raw = _read(zf, "word/_rels/document.xml.rels")
    out = {}
    if raw is None:
        return out
    for r in _xml(raw).iter(REL + "Relationship"):
        if r.get("TargetMode") == "External":
            out[r.get("Id", "")] = r.get("Target", "")
    return out


def _notes(zf, name, tag):
    raw = _read(zf, name)
    out = {}
    if raw is None:
        return out
    for n in _xml(raw).iter(W + tag):
        if n.get(W + "type") in ("separator", "continuationSeparator", "continuationNotice"):
            continue
        out[n.get(W + "id", "")] = n
    return out


def _heading_level(ctx, p):
    """Return (level, is_title). Level 0 means not a heading."""
    ppr = p.find(W + "pPr")
    if ppr is None:
        return 0, False
    ol = ppr.find(W + "outlineLvl")
    if ol is not None and _num(ol.get(W + "val")) is not None and _num(ol.get(W + "val")) < 6:
        return _num(ol.get(W + "val")) + 1, False
    ps = ppr.find(W + "pStyle")
    sid = ps.get(W + "val", "") if ps is not None else ""
    for _ in range(6):
        info = ctx.styles.get(sid)
        if info is None:
            m = _HEADING.match(sid.lower().replace(" ", ""))
            if m:
                return int(m.group(1)), False
            return (1, True) if sid.lower() == "title" else (0, False)
        name, based, outline = info
        m = _HEADING.match(name)
        if m:
            return int(m.group(1)), False
        if name == "title":
            return 1, True
        if outline is not None and outline < 6:
            return outline + 1, False
        sid = based
    return 0, False


def _has_title(ctx, body):
    return any(_heading_level(ctx, p)[1] for p in body.iter(W + "p"))


def _escape(text):
    return _ESC.sub(lambda m: "\\" + m.group(0), text)


def _run(r, link, segs, ctx):
    rpr = r.find(W + "rPr")
    bold = italic = code = False
    if rpr is not None:
        bold, italic = _on(rpr.find(W + "b")), _on(rpr.find(W + "i"))
        fonts = rpr.find(W + "rFonts")
        face = (fonts.get(W + "ascii", "") if fonts is not None else "").lower()
        style = rpr.find(W + "rStyle")
        code = any(m in face for m in MONO) or (style is not None and "code" in style.get(W + "val", "").lower())
    for ch in r:
        tag = ch.tag
        if tag == W + "t":
            segs.append((ch.text or "", bold, italic, code, link, False))
        elif tag == W + "tab":
            segs.append((" ", bold, italic, code, link, False))
        elif tag in (W + "br", W + "cr"):
            segs.append(("\n", False, False, False, link, False))
        elif tag == W + "noBreakHyphen":
            segs.append(("-", bold, italic, code, link, False))
        elif tag == W + "footnoteReference":
            segs.append((ctx.label("f", ch.get(W + "id", "")), False, False, False, None, True))
        elif tag == W + "endnoteReference":
            segs.append((ctx.label("e", ch.get(W + "id", "")), False, False, False, None, True))
        elif tag in (W + "drawing", W + "pict"):
            ctx.doc.warn("IMAGE_PLACEHOLDER")
            alt = ""
            for dp in ch.iter(WP + "docPr"):
                alt = dp.get("descr") or dp.get("title") or ""
            alt = escape_text(re.sub(r"[\[\]\n\r]", " ", alt).strip()[:120])
            segs.append(("[Image: %s]" % alt if alt else "[Image]", False, False, False, None, True))


def _collect(el, link, segs, ctx, depth=0):
    if depth > MAX_NEST:
        _fail("INVALID_INPUT", "Document markup is nested too deeply.")
    for ch in el:
        ctx.budget.tick()
        t = ch.tag
        if t == W + "r":
            _run(ch, link, segs, ctx)
        elif t == W + "hyperlink":
            target = ctx.rels.get(ch.get(R + "id", ""))
            safe = None
            if target:
                safe = safe_url(target, allow_http=True, strip_tracking=True)
                if safe is None:
                    ctx.doc.warn("UNSAFE_LINK_REMOVED")
            _collect(ch, safe, segs, ctx, depth + 1)
        elif t in (W + "ins", W + "smartTag", W + "fldSimple", W + "customXml", W + "moveTo", W + "sdtContent"):
            _collect(ch, link, segs, ctx, depth + 1)
        elif t == W + "sdt":
            content = ch.find(W + "sdtContent")
            if content is not None:
                _collect(content, link, segs, ctx, depth + 1)
        # w:del and w:moveFrom are tracked deletions: intentionally excluded.


def _render(segs):
    merged = []
    for s in segs:
        if merged and merged[-1][1:5] == s[1:5] and not s[5] and not merged[-1][5]:
            merged[-1] = (merged[-1][0] + s[0],) + merged[-1][1:]
        else:
            merged.append(s)
    out, i = [], 0
    while i < len(merged):
        text, bold, italic, code, link, raw = merged[i]
        if link is not None and not raw:
            j = i
            inner = []
            while j < len(merged) and merged[j][4] == link and not merged[j][5]:
                inner.append(_fmt(merged[j]))
                j += 1
            body = "".join(inner).strip()
            lead = " " if inner and inner[0][:1] == " " else ""
            trail = " " if inner and inner[-1][-1:] == " " else ""
            out.append(lead + ("[" + body + "](" + md_dest(link) + ")" if body else "") + trail)
            i = j
            continue
        out.append(text if raw else _fmt(merged[i]))
        i += 1
    return "".join(out).replace("\n", "  \n")


def _fmt(seg):
    text, bold, italic, code, _, _ = seg
    if not text.strip():
        return text
    core = text.strip(" ")
    lead, trail = text[: len(text) - len(text.lstrip(" "))], text[len(text.rstrip(" ")):]
    if "\n" in core:
        return _escape(text)
    if code:
        fence = "``" if "`" in core else "`"
        return lead + fence + core + fence + trail
    core = _escape(core)
    mark = "***" if bold and italic else "**" if bold else "*" if italic else ""
    return lead + mark + core + mark + trail


def _para_text(p, ctx):
    segs = []
    _collect(p, None, segs, ctx)
    return _render(segs).strip()


def _all_mono(p):
    runs = [r for r in p.iter(W + "r") if any(t.text and t.text.strip() for t in r.iter(W + "t"))]
    if not runs:
        return False
    for r in runs:
        f = r.find(W + "rPr/" + W + "rFonts")
        if f is None or not any(m in f.get(W + "ascii", "").lower() for m in MONO):
            return False
    return True


def _cell_text(tc, ctx):
    parts = []
    for p in tc.iter(W + "p"):
        t = _para_text(p, ctx).replace("  \n", " ")
        if t:
            parts.append(t)
    return " ".join(parts)


def _table(tbl, ctx):
    rows, merged = [], False
    for tr in tbl.findall(W + "tr"):
        row = []
        for tc in tr.findall(W + "tc"):
            pr = tc.find(W + "tcPr")
            if pr is not None:
                span = pr.find(W + "gridSpan")
                if (span is not None and span.get(W + "val", "1") != "1") or pr.find(W + "vMerge") is not None:
                    merged = True
            row.append(_cell_text(tc, ctx))
        if row:
            rows.append(row)
    if not rows:
        return
    ctx.flush()
    if merged:
        ctx.doc.warn("TABLE_MERGED_CELLS")
    ctx.doc.blocks.append(Block("table", rows=rows, lang="labeled" if merged else ""))


def _paragraph(p, ctx):
    level, is_title = _heading_level(ctx, p)
    text = _para_text(p, ctx)
    if not text:
        return
    if level:
        if ctx.title and not is_title:
            level = min(level + 1, 6)
        ctx.flush()
        plain = re.sub(r"\*+", "", text).replace("  \n", " ")
        ctx.doc.blocks.append(Block("heading", text=plain, level=level))
        return
    ppr = p.find(W + "pPr")
    num = ppr.find(W + "numPr") if ppr is not None else None
    if num is not None:
        nid = num.find(W + "numId")
        lvl = num.find(W + "ilvl")
        nid = nid.get(W + "val", "0") if nid is not None else "0"
        ilvl = lvl.get(W + "val", "0") if lvl is not None else "0"
        if nid != "0":
            fmt = ctx.nums.get(nid, {}).get(ilvl, "bullet")
            if ctx.code or (ctx.items and ctx.last_num != nid):
                ctx.flush()
            ctx.last_num = nid
            ctx.items.append((min(_num(ilvl) or 0, 6), fmt not in ("bullet", "none"), text.replace("  \n", " ")))
            return
    if _all_mono(p) and not ctx.items:
        ctx.code.append("".join(t.text or "" for t in p.iter(W + "t")))
        return
    ctx.flush()
    ctx.doc.blocks.append(Block("paragraph", text=_escape_start(text)))


def _walk(container, ctx, depth=0):
    if depth > MAX_NEST:
        _fail("INVALID_INPUT", "Document markup is nested too deeply.")
    for ch in container:
        ctx.budget.tick()
        t = ch.tag
        if t == W + "p":
            _paragraph(ch, ctx)
        elif t == W + "tbl":
            _table(ch, ctx)
        elif t == W + "sdt":
            content = ch.find(W + "sdtContent")
            if content is not None:
                _walk(content, ctx, depth + 1)
        elif t in (W + "ins", W + "customXml"):
            _walk(ch, ctx, depth + 1)


def convert_docx(data, policy, opts, doc, budget=None):
    """Return (doc, notes). Raises stable errors for unsafe or unreadable input."""
    budget = budget or WorkBudget.from_policy(policy)
    zf = _open(data, policy)
    raw = _read(zf, "word/document.xml")
    if raw is None:
        _fail("INVALID_INPUT", "The file has no Word document part.")
    root = _xml(raw)
    body = root.find(W + "body")
    if body is None:
        _fail("INVALID_INPUT", "The Word document part has no body.")
    ctx = _Ctx(doc, _styles(zf), _numbering(zf), _rels(zf), _notes(zf, "word/footnotes.xml", "footnote"),
               _notes(zf, "word/endnotes.xml", "endnote"), budget)
    ctx.title = _has_title(ctx, body)
    _walk(body, ctx)
    ctx.flush()
    if ctx.order:
        doc.blocks.append(Block("heading", text="Notes", level=2))
        for kind, nid in ctx.order:
            note = (ctx.foot if kind == "f" else ctx.end)[nid]
            text = " ".join(t for t in (_para_text(p, ctx).replace("  \n", " ") for p in note.iter(W + "p")) if t)
            doc.blocks.append(Block("paragraph", text="[^%d]: %s" % (ctx.labels[(kind, nid)], text)))
    names = zf.namelist()
    if any(re.match(r"word/(header|footer)\d*\.xml$", n) for n in names):
        doc.warn("HEADER_FOOTER_DROPPED")
    if opts.get("extract_images") or policy.get("extract_images"):
        doc.warn("IMAGE_EXTRACTION_UNSUPPORTED")
    return doc, ["docx:parts=%d" % len(names)]
