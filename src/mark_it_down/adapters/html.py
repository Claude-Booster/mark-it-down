"""Inert HTML adapter built on the stdlib parser. Never fetches subresources or runs scripts."""

import re
from html.parser import HTMLParser

from ..models import Block, Document
from ..normalize import escape_text, md_dest, safe_url

VOID = {"br", "hr", "img", "input", "meta", "link", "area", "base", "col", "embed", "source", "track", "wbr", "param"}
ACTIVE = {"script", "style", "noscript", "template", "iframe", "object", "embed", "svg", "canvas",
          "form", "select", "textarea", "head", "frame", "frameset", "applet", "dialog"}
CHROME_TAGS = {"nav", "header", "footer", "aside"}
CHROME_ROLES = {"navigation", "banner", "contentinfo", "complementary", "search"}
CHROME_WORDS = re.compile(r"cookie|consent|advert|popup|newsletter|sidebar|breadcrumb|share-bar", re.I)
BLOCK_BREAKERS = {"p", "div", "section", "article", "main", "figure", "figcaption", "dl", "dt", "dd", "address", "details", "summary"}
EVENT_ATTR = re.compile(r"^on", re.I)


class _Builder(HTMLParser):
    def __init__(self, doc, whole, base_url, allow_http, include_images, root_tag, budget=None):
        super().__init__(convert_charrefs=True)
        self.doc, self.whole = doc, whole
        self.budget = budget
        self.base, self.allow_http, self.include_images = base_url, allow_http, include_images
        self.root_tag = None if whole else root_tag
        self.in_root = 0
        self.skip = []
        self.buf = []
        self.links = []
        self.heading = None
        self.pre = None
        self.pre_lang = ""
        self.list_depth = -1
        self.list_ordered = []
        self.list_items = []
        self.in_li = False
        self.table = None
        self.row = None
        self.cell = None
        self.quote = None
        self.text_chars = 0
        self.script_count = 0
        self.code_depth = 0

    # ---- helpers
    def collecting(self):
        return self.root_tag is None or self.in_root > 0

    def emit(self, block):
        if self.quote is not None and block.kind in ("paragraph", "list"):
            self.quote.append(block.text if block.kind == "paragraph" else "\n".join(i[2] for i in block.items))
        else:
            self.doc.blocks.append(block)

    def text_of_buf(self):
        raw = "".join(self.buf)
        raw = re.sub(r"[ \t\f\v]+", " ", raw)
        raw = re.sub(r" ?\n ?", "\n", raw)
        return raw.strip()

    def flush_para(self):
        text = self.text_of_buf()
        self.buf = []
        self.links = []
        if text and self.cell is None and self.heading is None:
            self.emit(Block("paragraph", text=text.replace("\n", "  \n")))

    def flush_li(self):
        text = self.text_of_buf().replace("\n", " ")
        self.buf = []
        if text:
            self.list_items.append((max(self.list_depth, 0), self.list_ordered[-1] if self.list_ordered else False, text))
        self.in_li = False

    # ---- events
    def handle_starttag(self, tag, attrs):
        if self.budget is not None:
            self.budget.tick()
        a = {k: (v or "") for k, v in attrs}
        if tag == "script":
            self.script_count += 1
        if self.skip:
            if tag not in VOID:
                self.skip.append(tag)
            return
        chrome = (not self.whole) and (tag in CHROME_TAGS or a.get("role", "").lower() in CHROME_ROLES
                                       or CHROME_WORDS.search(a.get("class", "") + " " + a.get("id", "")))
        if tag in ACTIVE or chrome:
            if tag not in VOID:
                self.skip.append(tag)
            return
        if self.root_tag and tag == self.root_tag:
            self.in_root += 1
        if not self.collecting():
            return
        if tag in ("h1", "h2", "h3", "h4", "h5", "h6"):
            self.flush_para()
            self.heading = int(tag[1])
        elif tag in ("ul", "ol"):
            if self.in_li:
                self.flush_li()
            else:
                self.flush_para()
            self.list_depth += 1
            self.list_ordered.append(tag == "ol")
        elif tag == "li":
            if self.list_depth < 0:
                self.flush_para()
            else:
                self.flush_li()
                self.in_li = True
        elif tag == "pre":
            self.flush_para()
            self.pre = []
            self.pre_lang = ""
        elif tag == "code" and self.pre is not None:
            m = re.search(r"(?:language|lang)-([A-Za-z0-9_+.-]+)", a.get("class", ""))
            if m:
                self.pre_lang = m.group(1)
        elif tag == "table" and self.table is None:
            self.flush_para()
            self.table = []
        elif tag == "tr" and self.table is not None:
            self.row = []
        elif tag in ("td", "th") and self.row is not None:
            self.cell = True
            self.buf = []
        elif tag == "blockquote":
            self.flush_para()
            self.quote = []
        elif tag == "hr":
            self.flush_para()
            self.emit(Block("rule"))
        elif tag == "br":
            self.buf.append("\n")
        elif tag in BLOCK_BREAKERS:
            if not self.in_li and self.cell is None:
                self.flush_para()
        elif tag == "a":
            href = a.get("href", "")
            ok = safe_url(href, self.allow_http, True, self.base) if href else None
            if href and ok is None:
                self.doc.warn("UNSAFE_LINK_REMOVED")
            self.links.append((len(self.buf), ok))
        elif tag == "img":
            src = a.get("src", "")
            if src.strip().lower().startswith("data:"):
                self.doc.warn("DATA_URI_REMOVED")
            elif self.include_images and src:
                ok = safe_url(src, self.allow_http, False, self.base)
                if ok:
                    self.buf.append("![" + escape_text(re.sub(r"[\[\]\n]", " ", a.get("alt", "")).strip()) + "](" + md_dest(ok) + ")")
                else:
                    self.doc.warn("UNSAFE_LINK_REMOVED")
        elif tag in ("strong", "b"):
            self.buf.append("**")
        elif tag in ("em", "i"):
            self.buf.append("*")
        elif tag == "code" and self.pre is None:
            self.buf.append("`")
            self.code_depth += 1

    def handle_endtag(self, tag):
        if self.skip:
            if tag in self.skip:
                while self.skip and self.skip.pop() != tag:
                    pass
            return
        if self.root_tag and tag == self.root_tag and self.in_root > 0:
            self.in_root -= 1
            self.flush_para()
        if tag in ("h1", "h2", "h3", "h4", "h5", "h6") and self.heading:
            text = self.text_of_buf().replace("\n", " ")
            self.buf = []
            if text:
                self.emit(Block("heading", text=text, level=self.heading))
            self.heading = None
        elif tag in ("ul", "ol") and self.list_depth >= 0:
            if self.in_li:
                self.flush_li()
            self.list_depth -= 1
            self.list_ordered.pop()
            if self.list_depth < 0 and self.list_items:
                self.emit(Block("list", items=self.list_items))
                self.list_items = []
        elif tag == "li" and self.in_li:
            self.flush_li()
        elif tag == "pre" and self.pre is not None:
            self.emit(Block("code", text="".join(self.pre), lang=self.pre_lang))
            self.pre = None
        elif tag in ("td", "th") and self.cell is not None and self.row is not None:
            self.row.append(self.text_of_buf().replace("\n", " "))
            self.buf = []
            self.cell = None
        elif tag == "tr" and self.row is not None:
            if self.row:
                self.table.append(self.row)
            self.row = None
        elif tag == "table" and self.table is not None:
            if self.table:
                self.emit(Block("table", rows=self.table))
            self.table = None
        elif tag == "blockquote" and self.quote is not None:
            self.flush_para()
            if self.quote:
                self.doc.blocks.append(Block("quote", text="\n\n".join(self.quote)))
            self.quote = None
        elif tag == "a" and self.links:
            start, ok = self.links.pop()
            inner = "".join(self.buf[start:]).strip()
            if ok and inner:
                self.buf.insert(start, "[")
                self.buf.append("](" + md_dest(ok) + ")")
        elif tag in ("strong", "b"):
            self.buf.append("**")
        elif tag in ("em", "i"):
            self.buf.append("*")
        elif tag == "code" and self.pre is None:
            self.buf.append("`")
            self.code_depth = max(self.code_depth - 1, 0)
        elif tag in BLOCK_BREAKERS and not self.in_li and self.cell is None:
            self.flush_para()

    def handle_data(self, data):
        if self.budget is not None:
            self.budget.tick()
        if self.skip or not self.collecting():
            return
        if self.pre is not None:
            self.pre.append(data)
            return
        if data.strip():
            self.text_chars += len(data.strip())
        flat = re.sub(r"[ \t\r\n\f\v]+", " ", data)
        self.buf.append(flat if self.code_depth else escape_text(flat))

    def finish(self):
        self.close()
        if self.in_li:
            self.flush_li()
        if self.list_items:
            self.emit(Block("list", items=self.list_items))
        self.flush_para()


def _root_tag(html):
    low = html.lower()
    for tag in ("main", "article"):
        if re.search(r"<" + tag + r"[\s>]", low):
            return tag
    return None


def convert_html(html, whole=False, base_url=None, allow_http=False, include_images=False, budget=None):
    """Return (Document, stats). Stats hold text_chars and script_count for dynamic-page detection."""
    doc = Document(source_text="")
    builder = _Builder(doc, whole, base_url, allow_http, include_images, _root_tag(html), budget)
    builder.feed(html)
    builder.finish()
    return doc, {"text_chars": builder.text_chars, "script_count": builder.script_count}
