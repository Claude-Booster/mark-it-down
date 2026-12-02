"""CSV, JSON and XML serializers using safe stdlib parsers (DTDs and entities are rejected)."""

import csv
import io
import json
import xml.etree.ElementTree as ET

import re

from ..models import Block, Document, MarkItDownError
from ..normalize import escape_text
from .text import _escape_start

MAX_DEPTH = 50


def _fail(msg):
    raise MarkItDownError("INVALID_INPUT", msg)


def convert_csv(text, doc=None, budget=None):
    doc = doc or Document()
    sample = text[:4096]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel
    try:
        rows = [[escape_text(c) for c in row] for row in csv.reader(io.StringIO(text), dialect) if any(c.strip() for c in row)]
    except csv.Error:
        _fail("CSV could not be parsed.")
    if rows:
        doc.blocks.append(Block("table", rows=rows))
    return doc


def _scalar(v):
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    return escape_text(re.sub(r"\s+", " ", str(v)))


def _is_scalar(v):
    return not isinstance(v, (dict, list))


def emit(value, doc, level=2, name=None, depth=0, budget=None):
    if budget is not None:
        budget.tick()
    """Turn a JSON-like value into blocks, preserving hierarchy with headings, lists, and tables."""
    if depth > MAX_DEPTH:
        _fail("Structure is nested too deeply.")
    lvl = min(level, 6)
    if isinstance(value, dict):
        if name:
            doc.blocks.append(Block("heading", text=escape_text(str(name)), level=lvl))
        scalars = [(0, False, escape_text(str(k)) + ": " + _scalar(v)) for k, v in value.items() if _is_scalar(v)]
        if scalars:
            doc.blocks.append(Block("list", items=scalars))
        for k, v in value.items():
            if not _is_scalar(v):
                emit(v, doc, level + 1, k, depth + 1, budget)
    elif isinstance(value, list):
        if name:
            doc.blocks.append(Block("heading", text=escape_text(str(name)), level=lvl))
        if value and all(isinstance(v, dict) and v and all(_is_scalar(x) for x in v.values()) for v in value):
            keys = list(value[0].keys())
            if all(list(v.keys()) == keys for v in value):
                rows = [[escape_text(str(k)) for k in keys]] + [[_scalar(v[k]) for k in keys] for v in value]
                doc.blocks.append(Block("table", rows=rows))
                return
        if value and all(_is_scalar(v) for v in value):
            doc.blocks.append(Block("list", items=[(0, False, _scalar(v)) for v in value]))
            return
        for n, v in enumerate(value, 1):
            emit(v, doc, level + 1, "Item " + str(n), depth + 1, budget)
    else:
        doc.blocks.append(Block("paragraph", text=_escape_start(_scalar(value))))


def convert_json(text, doc=None, budget=None):
    doc = doc or Document()

    def reject(_):
        _fail("Non-finite JSON numbers are not accepted.")

    try:
        value = json.loads(text, parse_constant=reject)
    except (ValueError, RecursionError):
        _fail("JSON could not be parsed.")
    emit(value, doc, budget=budget)
    return doc


def _xml_to_value(el, depth=0, budget=None):
    if budget is not None:
        budget.tick()
    if depth > MAX_DEPTH:
        _fail("Structure is nested too deeply.")
    out = {}
    for k, v in el.attrib.items():
        out["@" + k] = v
    text = (el.text or "").strip()
    children = list(el)
    if not children and not out:
        return text
    if text:
        out["#text"] = text
    seen = {}
    for child in children:
        seen.setdefault(child.tag, []).append(_xml_to_value(child, depth + 1, budget))
    for tag, vals in seen.items():
        out[tag] = vals[0] if len(vals) == 1 else vals
    return out


def convert_xml(text, doc=None, budget=None):
    doc = doc or Document()
    low = text.lower()
    if "<!doctype" in low or "<!entity" in low:
        _fail("XML with a DTD or entity declaration is rejected.")
    try:
        root = ET.fromstring(text)
    except (ET.ParseError, ValueError, RecursionError):
        _fail("XML could not be parsed.")
    emit(_xml_to_value(root, 0, budget), doc, 2, root.tag, 0, budget)
    return doc
