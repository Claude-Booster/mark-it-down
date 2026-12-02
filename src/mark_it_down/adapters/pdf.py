"""Native, pure-stdlib PDF text-layer extractor.

Scope: unencrypted PDFs with a real text layer. Objects are found by scanning, not through the
cross-reference table, so damaged tables do not matter. Not supported: scanned pages (reported as
OCR_UNAVAILABLE), fonts without usable Unicode mapping, LZW and image filters, and faithful
multi-column or table layout (columns are read in drawing order and flagged with a warning).
"""

import base64
import math
import re
import zlib
from collections import Counter

from ..limits import WorkBudget
from ..models import Block, MarkItDownError
from .docx import _escape
from .text import _escape_start

MAX_STREAM = 64 * 1024 * 1024
MAX_DECODED_TOTAL = 256 * 1024 * 1024
MAX_CMAP_BYTES = 2 * 1024 * 1024
MAX_CMAP_BLOCKS = 4000
MAX_CMAP_ENTRIES = 70000
MAX_OBJECTS = 500_000
WS = b" \t\r\n\f\x00"
DELIMS = b"()<>[]{}/%"
_INT = re.compile(rb"^[+-]?\d+$")
_REAL = re.compile(rb"^[+-]?(\d+\.?\d*|\.\d+)$")
_CMAP_TOKEN = re.compile(rb"<[0-9A-Fa-f]*>|\[|\]")
_REF = re.compile(rb"[ \t\r\n\f\x00]+(\d+)[ \t\r\n\f\x00]+R(?![^\s\[\]<>/()%])")
_OBJ = re.compile(rb"(?<![0-9])(\d{1,10})[ \t\r\n\f\x00]+(\d{1,5})[ \t\r\n\f\x00]+obj(?![A-Za-z])")
_ENCRYPT = re.compile(rb"/Encrypt\s*(?:\d+\s+\d+\s+R|<<)")
_EI = re.compile(rb"[ \t\r\n\f\x00]EI(?=[ \t\r\n\f\x00]|$)")
GLYPHS = {
    "space": " ", "bullet": "\u2022", "endash": "\u2013", "emdash": "\u2014", "quoteleft": "\u2018", "quoteright": "\u2019",
    "quotedblleft": "\u201c", "quotedblright": "\u201d", "fi": "fi", "fl": "fl", "ellipsis": "...", "hyphen": "-",
    "period": ".", "comma": ",", "colon": ":", "semicolon": ";", "exclam": "!", "question": "?", "slash": "/",
    "parenleft": "(", "parenright": ")", "underscore": "_", "at": "@", "ampersand": "&", "percent": "%",
    "dollar": "$", "numbersign": "#", "plus": "+", "equal": "=", "less": "<", "greater": ">", "asterisk": "*",
    "bracketleft": "[", "bracketright": "]", "braceleft": "{", "braceright": "}", "quotesingle": "'",
    "quotedbl": '"', "bar": "|", "backslash": "\\", "tilde": "~", "asciicircum": "^", "grave": "`",
    "zero": "0", "one": "1", "two": "2", "three": "3", "four": "4", "five": "5", "six": "6", "seven": "7",
    "eight": "8", "nine": "9", "copyright": "\u00a9", "registered": "\u00ae", "trademark": "\u2122",
    "degree": "\u00b0", "plusminus": "\u00b1", "section": "\u00a7", "Euro": "\u20ac", "periodcentered": "\u00b7",
}


def _fail(code, msg):
    raise MarkItDownError(code, msg)


class Name(str):
    pass


class Keyword(str):
    pass


class Ref:
    __slots__ = ("num",)

    def __init__(self, num):
        self.num = num


class Stream:
    __slots__ = ("d", "raw")

    def __init__(self, d, raw):
        self.d, self.raw = d, raw


class _Lexer:
    def __init__(self, data, pos=0, refs=True):
        self.d, self.p, self.refs = data, pos, refs

    def skip(self):
        d, n, p = self.d, len(self.d), self.p
        while p < n:
            c = d[p]
            if c in WS:
                p += 1
            elif c == 0x25:
                while p < n and d[p] not in b"\r\n":
                    p += 1
            else:
                break
        self.p = p

    def read(self, depth=0):
        if depth > 64:
            raise ValueError("too deep")
        self.skip()
        d, p = self.d, self.p
        if p >= len(d):
            raise EOFError
        c = d[p]
        if c == 0x2F:
            return self._name()
        if c == 0x28:
            return self._string()
        if c == 0x3C:
            if d[p + 1:p + 2] == b"<":
                self.p += 2
                out = {}
                while True:
                    key = self.read(depth + 1)
                    if isinstance(key, Keyword):
                        if key == ">>":
                            return out
                        continue
                    val = self.read(depth + 1)
                    if isinstance(val, Keyword):
                        if val == ">>":
                            return out
                        val = None
                    if isinstance(key, Name):
                        out[str(key)] = val
            return self._hex()
        if c == 0x5B:
            self.p += 1
            arr = []
            while True:
                v = self.read(depth + 1)
                if isinstance(v, Keyword) and v == "]":
                    return arr
                arr.append(v)
        if c in b")]}>":
            if c == 0x3E and d[p + 1:p + 2] == b">":
                self.p += 2
                return Keyword(">>")
            self.p += 1
            return Keyword(chr(c))
        if c == 0x7B:
            self.p += 1
            return Keyword("{")
        q = p
        n = len(d)
        while q < n and d[q] not in WS and d[q] not in DELIMS:
            q += 1
        tok = d[p:q]
        self.p = q
        if _INT.match(tok):
            val = int(tok) if len(tok) <= 18 else 0
            if self.refs and val >= 0:
                m = _REF.match(d, q)
                if m:
                    self.p = m.end()
                    return Ref(val)
            return val
        if _REAL.match(tok):
            val = float(tok) if len(tok) <= 40 else 0.0
            return val if math.isfinite(val) else 0.0
        if tok == b"true":
            return True
        if tok == b"false":
            return False
        if tok == b"null":
            return None
        return Keyword(tok.decode("latin-1"))

    def _name(self):
        d, p = self.d, self.p + 1
        q = p
        n = len(d)
        while q < n and d[q] not in WS and d[q] not in DELIMS:
            q += 1
        self.p = q
        raw = d[p:q]
        raw = re.sub(rb"#([0-9A-Fa-f]{2})", lambda m: bytes([int(m.group(1), 16)]), raw)
        return Name(raw.decode("latin-1"))

    def _string(self):
        d, p, n = self.d, self.p + 1, len(self.d)
        out, depth = bytearray(), 1
        while p < n:
            c = d[p]
            if c == 0x5C and p + 1 < n:
                e = d[p + 1]
                p += 2
                mapped = {0x6E: 10, 0x72: 13, 0x74: 9, 0x62: 8, 0x66: 12, 0x28: 40, 0x29: 41, 0x5C: 92}
                if e in mapped:
                    out.append(mapped[e])
                elif 0x30 <= e <= 0x37:
                    digits = chr(e)
                    while p < n and len(digits) < 3 and 0x30 <= d[p] <= 0x37:
                        digits += chr(d[p])
                        p += 1
                    out.append(int(digits, 8) & 0xFF)
                elif e in b"\r\n":
                    if e == 13 and p < n and d[p] == 10:
                        p += 1
                else:
                    out.append(e)
                continue
            p += 1
            if c == 0x28:
                depth += 1
            elif c == 0x29:
                depth -= 1
                if depth == 0:
                    break
            out.append(c)
        self.p = p
        return bytes(out)

    def _hex(self):
        end = self.d.find(b">", self.p)
        if end < 0:
            end = len(self.d)
        raw = re.sub(rb"[^0-9A-Fa-f]", b"", self.d[self.p + 1:end])
        if len(raw) % 2:
            raw += b"0"
        self.p = end + 1
        return bytes.fromhex(raw.decode("ascii"))


class _Pdf:
    def __init__(self, data, policy, budget=None):
        self.data = data
        self.policy = policy
        self.budget = budget or WorkBudget.from_policy(policy)
        self.offsets = {}
        self.cache = {}
        self.decoded_total = 0
        self.warnings = set()
        self.objstm = None
        count = 0
        for m in _OBJ.finditer(data):
            self.offsets[int(m.group(1))] = m.end()
            count += 1
            if count > MAX_OBJECTS:
                _fail("INPUT_TOO_LARGE", "PDF has too many objects.")

    # ---- objects
    def get(self, num, depth=0):
        if num in self.cache:
            return self.cache[num]
        val = None
        if num in self.offsets:
            val = self._parse_at(self.offsets[num], depth)
        else:
            val = self._from_objstm(num)
        self.cache[num] = val
        return val

    def resolve(self, v, depth=0):
        while isinstance(v, Ref) and depth < 20:
            v = self.get(v.num)
            depth += 1
        return v

    def _parse_at(self, pos, depth):
        self.budget.tick(4)
        lex = _Lexer(self.data, pos)
        try:
            val = lex.read()
        except (EOFError, ValueError, RecursionError):
            return None
        if not isinstance(val, dict):
            return val
        lex.skip()
        p = lex.p
        if self.data[p:p + 6] != b"stream":
            return val
        p += 6
        if self.data[p:p + 2] == b"\r\n":
            p += 2
        elif self.data[p:p + 1] in (b"\n", b"\r"):
            p += 1
        length = val.get("Length")
        if isinstance(length, Ref) and depth < 3:
            length = self.get(length.num, depth + 1)
        end = None
        if isinstance(length, int) and length >= 0 and re.match(rb"\s*endstream", self.data[p + length:p + length + 20]):
            end = p + length
        if end is None:
            end = self.data.find(b"endstream", p)
            if end < 0:
                end = len(self.data)
            while end > p and self.data[end - 1] in b"\r\n":
                end -= 1
        return Stream(val, self.data[p:end])

    def _from_objstm(self, num):
        if self.objstm is None:
            self.objstm = {}
            if b"/ObjStm" in self.data:
                for n in list(self.offsets):
                    s = self.get(n)
                    if isinstance(s, Stream) and s.d.get("Type") == "ObjStm":
                        body = self.decode(s)
                        first, cnt = self.resolve(s.d.get("First")), self.resolve(s.d.get("N"))
                        if body is None or not isinstance(first, int) or not isinstance(cnt, int):
                            continue
                        nums = re.findall(rb"\d+", body[:first])
                        for i in range(min(cnt, len(nums) // 2)):
                            self.objstm.setdefault(int(nums[2 * i]), (body, first + int(nums[2 * i + 1])))
        hit = self.objstm.get(num)
        if not hit:
            return None
        try:
            return _Lexer(hit[0], hit[1]).read()
        except (EOFError, ValueError, RecursionError):
            return None

    # ---- streams
    def decode(self, st):
        flt = self.resolve(st.d.get("Filter"))
        filters = [self.resolve(f) for f in (flt if isinstance(flt, list) else [flt])] if flt is not None else []
        data = st.raw
        for f in filters:
            f = str(f)
            if f in ("FlateDecode", "Fl"):
                dec = zlib.decompressobj()
                try:
                    data = dec.decompress(data, MAX_STREAM)
                except zlib.error:
                    self.warnings.add("PDF_STREAM_CORRUPT")
                    data = b""
                if dec.unconsumed_tail:
                    _fail("INPUT_TOO_LARGE", "A PDF stream expands beyond the size cap.")
            elif f in ("ASCIIHexDecode", "AHx"):
                data = bytes.fromhex(re.sub(rb"[^0-9A-Fa-f]", b"", data.split(b">")[0]).decode("ascii") + ("0" if len(re.sub(rb"[^0-9A-Fa-f]", b"", data.split(b">")[0])) % 2 else ""))
            elif f in ("ASCII85Decode", "A85"):
                body = data.strip()
                if len(body) * 4 > MAX_STREAM:
                    _fail("INPUT_TOO_LARGE", "A PDF stream expands beyond the size cap.")
                try:
                    data = base64.a85decode(body, adobe=body.startswith(b"<~"))
                except ValueError:
                    self.warnings.add("PDF_STREAM_CORRUPT")
                    return None
            else:
                self.warnings.add("UNSUPPORTED_FILTER")
                return None
        parms = self.resolve(st.d.get("DecodeParms"))
        if isinstance(parms, dict) and isinstance(self.resolve(parms.get("Predictor")), int) and self.resolve(parms.get("Predictor")) > 1:
            self.warnings.add("UNSUPPORTED_FILTER")
            return None
        self.decoded_total += len(data)
        if self.decoded_total > MAX_DECODED_TOTAL:
            _fail("INPUT_TOO_LARGE", "Decoded PDF content exceeds the size cap.")
        return data

    # ---- structure
    def check_encrypted(self):
        if _ENCRYPT.search(self.data):
            _fail("ENCRYPTED_INPUT", "Encrypted PDF input is not processed.")

    def page_list(self):
        root = None
        for n in sorted(self.offsets):
            v = self.get(n)
            if isinstance(v, dict) and v.get("Type") == "Catalog":
                root = v
        pages, seen = [], set()

        def walk(node, res, depth):
            if depth > 40:
                return
            if isinstance(node, Ref):
                if node.num in seen:
                    return
                seen.add(node.num)
            d = self.resolve(node)
            if not isinstance(d, dict):
                return
            res = d.get("Resources", res)
            kids = self.resolve(d.get("Kids"))
            if isinstance(kids, list) and d.get("Type") != "Page":
                for k in kids:
                    walk(k, res, depth + 1)
            else:
                pages.append((d, res))

        if root is not None and root.get("Pages") is not None:
            walk(root["Pages"], None, 0)
        if not pages:
            for n in sorted(self.offsets):
                v = self.get(n)
                if isinstance(v, dict) and v.get("Type") == "Page":
                    pages.append((v, v.get("Resources")))
        if len(pages) > self.policy["max_pages"]:
            _fail("INPUT_TOO_LARGE", "PDF exceeds the configured page limit.")
        return pages

    def content(self, page):
        c = self.resolve(page.get("Contents"))
        items = c if isinstance(c, list) else [c]
        out = []
        for it in items:
            s = self.resolve(it)
            if isinstance(s, Stream):
                body = self.decode(s)
                if body:
                    out.append(body)
        return b"\n".join(out)


# ---- fonts

def _hex_tokens(block):
    """Linear tokenizer: hex strings and square brackets, in order."""
    return _CMAP_TOKEN.findall(block)


def _sections(data, begin, end):
    """Yield the bytes between each begin/end pair using plain find (linear)."""
    pos, count = 0, 0
    while True:
        i = data.find(begin, pos)
        if i < 0:
            return
        j = data.find(end, i + len(begin))
        count += 1
        if count > MAX_CMAP_BLOCKS:
            _fail("INPUT_TOO_LARGE", "ToUnicode map has too many sections.")
        if j < 0:
            j = len(data)
        yield data[i + len(begin):j]
        pos = j + len(end)


def _dec16(tok):
    h = tok[1:-1]
    if len(h) > 64:
        h = h[:64]
    h = h + b"0" * (len(h) % 2)
    return bytes.fromhex(h.decode("ascii")).decode("utf-16-be", "replace")


def parse_cmap(data):
    """Parse a ToUnicode CMap without backtracking. Sizes and entry counts are capped."""
    if len(data) > MAX_CMAP_BYTES:
        _fail("INPUT_TOO_LARGE", "ToUnicode map is too large.")
    mapping, width, entries = {}, None, 0
    for block in _sections(data, b"begincodespacerange", b"endcodespacerange"):
        toks = _hex_tokens(block)
        if toks and toks[0].startswith(b"<"):
            width = len(toks[0]) - 2 >> 1
    for block in _sections(data, b"beginbfchar", b"endbfchar"):
        toks = [t for t in _hex_tokens(block) if t.startswith(b"<")]
        for a in range(0, len(toks) - 1, 2):
            entries += 1
            if entries > MAX_CMAP_ENTRIES:
                _fail("INPUT_TOO_LARGE", "ToUnicode map has too many entries.")
            if len(toks[a]) <= 10:
                mapping[int(toks[a][1:-1], 16)] = _dec16(toks[a + 1])
    for block in _sections(data, b"beginbfrange", b"endbfrange"):
        toks = _hex_tokens(block)
        a = 0
        while a + 2 < len(toks):
            lo_t, hi_t, dst = toks[a], toks[a + 1], toks[a + 2]
            if not (lo_t.startswith(b"<") and hi_t.startswith(b"<")) or len(lo_t) > 10 or len(hi_t) > 10:
                a += 1
                continue
            lo, hi = int(lo_t[1:-1] or b"0", 16), int(hi_t[1:-1] or b"0", 16)
            span = hi - lo + 1
            if dst == b"[":
                k, a = 0, a + 3
                while a < len(toks) and toks[a] != b"]":
                    if toks[a].startswith(b"<") and lo + k <= hi:
                        entries += 1
                        if entries > MAX_CMAP_ENTRIES:
                            _fail("INPUT_TOO_LARGE", "ToUnicode map has too many entries.")
                        mapping[lo + k] = _dec16(toks[a])
                        k += 1
                    a += 1
                a += 1
                continue
            a += 3
            if span <= 0 or span > 65536 or not dst.startswith(b"<"):
                continue
            entries += span
            if entries > MAX_CMAP_ENTRIES:
                _fail("INPUT_TOO_LARGE", "ToUnicode map has too many entries.")
            base = _dec16(dst)
            if not base:
                continue
            for k in range(span):
                mapping[lo + k] = base[:-1] + chr(min(ord(base[-1]) + k, 0x10FFFF))
    return mapping, width

class _Font:
    def __init__(self, pdf, fd):
        self.cmap, self.wide, self.undecodable = None, False, False
        self.widths, self.first, self.default_w = {}, 0, 0.5
        base = str(pdf.resolve(fd.get("BaseFont")) or "")
        self.bold = any(k in base.lower() for k in ("bold", "black", "heavy"))
        subtype = str(pdf.resolve(fd.get("Subtype")) or "")
        cs = None
        tu = pdf.resolve(fd.get("ToUnicode"))
        if isinstance(tu, Stream):
            body = pdf.decode(tu)
            if body:
                self.cmap, cs = parse_cmap(body)
        if subtype == "Type0":
            self.wide = cs != 1
            if self.cmap is None or not self.cmap:
                self.undecodable = True
            desc = pdf.resolve(fd.get("DescendantFonts"))
            df = pdf.resolve(desc[0]) if isinstance(desc, list) and desc else None
            if isinstance(df, dict):
                dw = pdf.resolve(df.get("DW"))
                self.default_w = (dw / 1000.0) if isinstance(dw, (int, float)) else 1.0
                w = pdf.resolve(df.get("W"))
                if isinstance(w, list):
                    self._cid_widths([pdf.resolve(x) for x in w], pdf)
        else:
            self.table = self._simple(pdf, fd)
            first = pdf.resolve(fd.get("FirstChar"))
            ws = pdf.resolve(fd.get("Widths"))
            if isinstance(first, int) and isinstance(ws, list):
                self.first = first
                for i, wv in enumerate(ws[:512]):
                    wv = pdf.resolve(wv)
                    if isinstance(wv, (int, float)):
                        self.widths[first + i] = wv / 1000.0

    def _cid_widths(self, w, pdf):
        i = 0
        while i < len(w) - 1 and i < 20000:
            a, b = w[i], w[i + 1]
            if isinstance(a, int) and isinstance(b, list):
                for k, wv in enumerate(b[:2000]):
                    wv = pdf.resolve(wv)
                    if isinstance(wv, (int, float)):
                        self.widths[a + k] = wv / 1000.0
                i += 2
            elif isinstance(a, int) and isinstance(b, int) and i + 2 < len(w) and isinstance(w[i + 2], (int, float)):
                for c in range(a, min(b, a + 3000) + 1):
                    self.widths[c] = w[i + 2] / 1000.0
                i += 3
            else:
                i += 1

    def _simple(self, pdf, fd):
        enc = pdf.resolve(fd.get("Encoding"))
        codec = "cp1252"
        diffs = {}
        if isinstance(enc, Name) and "MacRoman" in enc:
            codec = "mac_roman"
        if isinstance(enc, dict):
            be = pdf.resolve(enc.get("BaseEncoding"))
            if isinstance(be, Name) and "MacRoman" in be:
                codec = "mac_roman"
            arr = pdf.resolve(enc.get("Differences"))
            code = 0
            for item in arr if isinstance(arr, list) else []:
                item = pdf.resolve(item)
                if isinstance(item, int):
                    code = item
                elif isinstance(item, Name):
                    diffs[code] = _glyph(str(item))
                    code += 1
        return codec, diffs

    def decode(self, raw):
        """Return list of (text, width_fraction, is_single_byte_space, ok)."""
        out = []
        if self.wide:
            codes = [(raw[i] << 8) | raw[i + 1] for i in range(0, len(raw) - 1, 2)]
        else:
            codes = list(raw)
        for c in codes:
            if self.cmap and c in self.cmap:
                t = self.cmap[c]
            elif self.undecodable or self.wide:
                t = None
            else:
                codec, diffs = self.table
                if c in diffs:
                    t = diffs[c]
                elif self.cmap:
                    t = None
                else:
                    try:
                        t = bytes([c]).decode(codec)
                    except UnicodeDecodeError:
                        t = None
            out.append((t, self.widths.get(c, self.default_w), (not self.wide) and c == 32))
        return out


def _glyph(name):
    if name in GLYPHS:
        return GLYPHS[name]
    if len(name) == 1:
        return name
    m = re.match(r"^uni([0-9A-Fa-f]{4})$", name)
    return chr(int(m.group(1), 16)) if m else None


# ---- interpreter

def _mul(m, n):
    a, b, c, d, e, f = m
    A, B, C, D, E, F = n
    return (a * A + b * C, a * B + b * D, c * A + d * C, c * B + d * D, e * A + f * C + E, e * B + f * D + F)


class _Interp:
    def __init__(self, pdf, fonts, stats):
        self.pdf, self.fonts, self.stats = pdf, fonts, stats
        self.chunks = []
        self.budget = pdf.budget

    def font(self, res, name):
        res = self.pdf.resolve(res)
        fonts = self.pdf.resolve(res.get("Font")) if isinstance(res, dict) else None
        ref = fonts.get(name) if isinstance(fonts, dict) else None
        key = ref.num if isinstance(ref, Ref) else id(ref)
        if key not in self.fonts:
            fd = self.pdf.resolve(ref)
            self.fonts[key] = _Font(self.pdf, fd) if isinstance(fd, dict) else None
        return self.fonts[key]

    def run(self, content, res, ctm=(1, 0, 0, 1, 0, 0), depth=0):
        lex = _Lexer(content, 0, refs=False)
        stack, gstack = [], []
        tm = tlm = (1, 0, 0, 1, 0, 0)
        font, fs, tc, tw, th, tl = None, 0.0, 0.0, 0.0, 1.0, 0.0
        while True:
            try:
                tok = lex.read()
            except EOFError:
                return
            except (ValueError, RecursionError):
                return
            if not isinstance(tok, Keyword):
                stack.append(tok)
                if len(stack) > 512:
                    stack = stack[-64:]
                continue
            op = str(tok)
            self.budget.tick()
            a = stack
            try:
                if op == "BT":
                    tm = tlm = (1, 0, 0, 1, 0, 0)
                elif op == "Tf" and len(a) >= 2:
                    font = self.font(res, str(a[-2]))
                    fs = float(a[-1]) if isinstance(a[-1], (int, float)) else 0.0
                elif op in ("Td", "TD") and len(a) >= 2:
                    tx, ty = float(a[-2]), float(a[-1])
                    if op == "TD":
                        tl = -ty
                    tlm = _mul((1, 0, 0, 1, tx, ty), tlm)
                    tm = tlm
                elif op == "Tm" and len(a) >= 6:
                    tm = tlm = tuple(float(x) for x in a[-6:])
                elif op == "T*":
                    tlm = _mul((1, 0, 0, 1, 0, -tl), tlm)
                    tm = tlm
                elif op == "TL" and a:
                    tl = float(a[-1])
                elif op == "Tc" and a:
                    tc = float(a[-1])
                elif op == "Tw" and a:
                    tw = float(a[-1])
                elif op == "Tz" and a:
                    th = float(a[-1]) / 100.0
                elif op == "q":
                    gstack.append(ctm)
                elif op == "Q" and gstack:
                    ctm = gstack.pop()
                elif op == "cm" and len(a) >= 6:
                    ctm = _mul(tuple(float(x) for x in a[-6:]), ctm)
                elif op in ("Tj", "'", '"', "TJ"):
                    if op in ("'", '"'):
                        if op == '"' and len(a) >= 3:
                            tw, tc = float(a[-3]), float(a[-2])
                        tlm = _mul((1, 0, 0, 1, 0, -tl), tlm)
                        tm = tlm
                    items = a[-1] if a and isinstance(a[-1], list) else a[-1:] if a else []
                    tm = self._show(items, font, fs, tc, tw, th, tm, ctm)
                elif op == "Do" and a and depth < 4:
                    self._xobject(res, str(a[-1]), ctm, depth)
                elif op == "BI":
                    m = _EI.search(content, lex.p)
                    lex.p = m.end() if m else len(content)
                    self.stats["images"] += 1
            except (TypeError, ValueError, IndexError, OverflowError, ArithmeticError):
                pass
            stack = []

    def _xobject(self, res, name, ctm, depth):
        res = self.pdf.resolve(res)
        xo = self.pdf.resolve(res.get("XObject")) if isinstance(res, dict) else None
        obj = self.pdf.resolve(xo.get(name)) if isinstance(xo, dict) else None
        if not isinstance(obj, Stream):
            return
        sub = self.pdf.resolve(obj.d.get("Subtype"))
        if sub == "Image":
            self.stats["images"] += 1
        elif sub == "Form":
            body = self.pdf.decode(obj)
            mat = self.pdf.resolve(obj.d.get("Matrix"))
            m = tuple(float(self.pdf.resolve(x)) for x in mat) if isinstance(mat, list) and len(mat) == 6 else (1, 0, 0, 1, 0, 0)
            if body:
                self.run(body, obj.d.get("Resources", res), _mul(m, ctm), depth + 1)

    def _show(self, items, font, fs, tc, tw, th, tm, ctm):
        if font is None:
            return tm
        text, start, bad = [], None, 0
        size = 0.0
        for it in items:
            if isinstance(it, (int, float)):
                tx = -float(it) / 1000.0 * fs * th
                tm = _mul((1, 0, 0, 1, tx, 0), tm)
                if it <= -170 and text and not text[-1].endswith(" "):
                    text.append(" ")
                continue
            if not isinstance(it, bytes):
                continue
            for t, w, is_space in font.decode(it):
                m = _mul(tm, ctm)
                if start is None:
                    start = (m[4], m[5])
                    size = fs * math.hypot(m[2], m[3])
                if t is None:
                    bad += 1
                else:
                    text.append(t)
                adv = (w * fs + tc + (tw if is_space else 0.0)) * th
                tm = _mul((1, 0, 0, 1, adv, 0), tm)
        joined = "".join(text)
        self.stats["undecodable"] += bad
        if start is not None and joined and not (math.isfinite(start[0]) and math.isfinite(start[1]) and math.isfinite(size)):
            return tm
        if start is not None and joined:
            end = _mul(tm, ctm)[4]
            self.stats["chars"] += len(joined.strip())
            self.chunks.append((start[0], start[1], end, joined, abs(size), font.bold))
        return tm


# ---- layout

def _lines(chunks, budget=None):
    if budget is not None:
        budget.tick(len(chunks) // 8 + 1)
    chunks = sorted(chunks, key=lambda c: (-c[1], c[0]))
    groups = []
    for c in chunks:
        if groups and abs(groups[-1][0][1] - c[1]) <= 0.35 * max(c[4], groups[-1][0][4], 1.0):
            groups[-1].append(c)
        else:
            groups.append([c])
    lines, wide = [], 0
    for g in groups:
        g.sort(key=lambda c: c[0])
        text, prev_end = "", None
        for c in g:
            piece = c[3]
            if prev_end is not None:
                gap = c[0] - prev_end
                if gap > 5 * max(c[4], 1.0):
                    wide += 1
                if gap > 0.12 * max(c[4], 1.0) and not text.endswith(" ") and not piece.startswith(" "):
                    text += " "
            text += piece
            prev_end = c[2]
        text = re.sub(r"\s+", " ", text).strip()
        if not text:
            continue
        main = max(g, key=lambda c: len(c[3].strip()))
        bold = sum(len(c[3]) for c in g if c[5]) >= 0.6 * sum(len(c[3]) for c in g)
        lines.append({"y": g[0][1], "x": g[0][0], "size": round(main[4] * 2) / 2.0, "text": text, "bold": bold})
    return lines, wide


def _norm_key(text):
    return re.sub(r"\d+", "#", text.lower())


def _drop_repeats(pages):
    if len(pages) < 3:
        return 0
    counts = Counter()
    for lines in pages:
        zone = lines[:2] + lines[-2:] if len(lines) > 4 else []
        for key in {_norm_key(l["text"]) for l in zone}:
            counts[key] += 1
    need = max(3, math.ceil(0.6 * len(pages)))
    repeated = {k for k, v in counts.items() if v >= need}
    dropped = 0
    for i, lines in enumerate(pages):
        keep = []
        for j, l in enumerate(lines):
            edge = len(lines) > 4 and (j < 2 or j >= len(lines) - 2)
            if edge and _norm_key(l["text"]) in repeated:
                dropped += 1
            else:
                keep.append(l)
        pages[i] = keep
    return dropped


_BULLET = re.compile("^([\u2022\u25e6\u25aa\u25cf\u25cb\u00b7\\-\u2013\u2014*])\\s+(\\S.*)$")
_NUMBERED = re.compile(r"^(\d{1,3})[.)]\s+(\S.*)$")


def _blocks(pages, infer, budget=None):
    if budget is not None:
        budget.tick(sum(len(p) for p in pages) // 4 + 1)
    sizes = Counter()
    for lines in pages:
        for l in lines:
            sizes[l["size"]] += len(l["text"])
    body = sizes.most_common(1)[0][0] if sizes else 0
    big = sorted({s for s in sizes if infer and s >= body * 1.15 and body > 0}, reverse=True)
    level = {s: min(i + 1, 4) for i, s in enumerate(big)}
    item_x = [l["x"] for lines in pages for l in lines if _BULLET.match(l["text"]) or _NUMBERED.match(l["text"])]
    base_x = min(item_x) if item_x else 0
    blocks, items, cur = [], [], None

    def flush():
        nonlocal items, cur
        if items:
            blocks.append(Block("list", items=items))
            items = []
        if cur:
            blocks.append(Block("paragraph", text=_escape_start(_escape(cur["text"]))))
            cur = None

    def join(a, b):
        if a.endswith("-") and len(a) > 1 and a[-2].isalpha() and b[:1].islower():
            return a[:-1] + b
        return a + " " + b

    for lines in pages:
        first = True
        for l in lines:
            text, size = l["text"], l["size"]
            if size in level and len(text) <= 160:
                prev = blocks[-1] if blocks and not cur and not items else None
                if prev is not None and prev.kind == "heading" and prev.level == level[size] and not first:
                    prev.text = join(prev.text, _escape(text))
                else:
                    flush()
                    blocks.append(Block("heading", text=_escape(text), level=level[size]))
                first = False
                continue
            mb, mn = _BULLET.match(text), _NUMBERED.match(text)
            if mb or mn:
                if cur:
                    flush()
                depth = min(int(max(l["x"] - base_x, 0) / max(size * 1.5, 1)), 3)
                items.append((depth, bool(mn), _escape((mn or mb).group(2))))
                cur = None
                first = False
                continue
            if items and not first and l["x"] > base_x:
                d, o, t = items[-1]
                items[-1] = (d, o, join(t, _escape(text)))
                first = False
                continue
            if items:
                flush()
            if cur is not None and abs(cur["size"] - size) < 0.6 and (
                    (not first and cur["y"] - l["y"] <= 1.9 * size and cur["y"] >= l["y"])
                    or (first and not re.search(r"[.!?:;]$", cur["text"]) and text[:1].islower())):
                cur["text"] = join(cur["text"], text)
                cur["y"] = l["y"]
            else:
                flush()
                cur = {"text": text, "size": size, "y": l["y"]}
            first = False
    flush()
    return blocks


def convert_pdf(data, policy, opts, doc, budget=None):
    """Return (doc, notes). Never invents text: image-only input is reported, not guessed."""
    if not data.startswith(b"%PDF-"):
        _fail("UNSUPPORTED_FORMAT", "Not a PDF.")
    pdf = _Pdf(data, policy, budget)
    pdf.check_encrypted()
    pages = pdf.page_list()
    if not pages:
        _fail("INVALID_INPUT", "No pages could be found in the PDF.")
    stats = {"chars": 0, "undecodable": 0, "images": 0}
    fonts, per_page, empty, wide_total = {}, [], 0, 0
    for page, res in pages:
        it = _Interp(pdf, fonts, stats)
        before = stats["chars"]
        it.run(pdf.content(page), res if res is not None else page.get("Resources"))
        if stats["chars"] - before < 3:
            empty += 1
        lines, wide = _lines(it.chunks, pdf.budget)
        wide_total += wide
        per_page.append(lines)
    for w in sorted(pdf.warnings):
        doc.warn(w)
    shown = stats["chars"] + stats["undecodable"]
    if stats["chars"] == 0:
        if stats["undecodable"] > 0:
            doc.warn("FONT_UNDECODABLE")
            _fail("CONVERSION_LOW_CONFIDENCE", "Text uses fonts without a usable Unicode mapping; nothing was invented.")
        if pdf.warnings & {"UNSUPPORTED_FILTER"}:
            _fail("CONVERSION_LOW_CONFIDENCE", "Page content uses an unsupported filter.")
        _fail("OCR_UNAVAILABLE", "No text layer found (image-only or scanned PDF). Local OCR is not provisioned; there is no cloud fallback.")
    if empty / len(pages) >= 0.5:
        _fail("OCR_UNAVAILABLE", "Most pages have no text layer. Local OCR is not provisioned; there is no cloud fallback.")
    if stats["undecodable"] / max(shown, 1) > 0.3:
        doc.warn("FONT_UNDECODABLE")
        _fail("CONVERSION_LOW_CONFIDENCE", "Too much text uses fonts without a Unicode mapping.")
    if stats["undecodable"]:
        doc.warn("FONT_UNDECODABLE")
    if empty:
        doc.warn("EMPTY_PAGES")
    if stats["images"]:
        doc.warn("IMAGES_NOT_EXTRACTED")
    if wide_total >= 3:
        doc.warn("LAYOUT_COLUMNS_OR_TABLES_UNSUPPORTED")
    if _drop_repeats(per_page):
        doc.warn("HEADER_FOOTER_DROPPED")
    doc.blocks.extend(_blocks(per_page, opts.get("pdf_headings", True), pdf.budget))
    return doc, ["pdf:pages=%d" % len(pages)]
