"""Byte-signature sniffing. The file extension is advisory only and never selects an adapter alone."""

import codecs
import io
import json
import os
import re
import zipfile
from dataclasses import dataclass, field

from .models import MarkItDownError

OLE_MAGIC = bytes.fromhex("D0CF11E0A1B11AE1")
ENCRYPTED_PACKAGE = "EncryptedPackage".encode("utf-16-le")
BINARY_SIGNATURES = (
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"GIF87a", "gif"),
    (b"GIF89a", "gif"),
    (b"\x1f\x8b", "gzip"),
    (b"\x7fELF", "elf"),
    (b"MZ", "pe"),
    (b"Rar!", "rar"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
)
EXT_KIND = {
    ".txt": "txt", ".text": "txt", ".log": "txt", ".md": "md", ".markdown": "md",
    ".html": "html", ".htm": "html", ".csv": "csv", ".tsv": "csv", ".json": "json", ".xml": "xml",
    ".pdf": "pdf", ".docx": "docx", ".pptx": "pptx", ".xlsx": "xlsx", ".odt": "odt", ".epub": "epub",
    ".rtf": "rtf", ".doc": "legacy_office", ".xls": "legacy_office", ".ppt": "legacy_office",
}
LOCAL_KINDS = ("txt", "md", "html", "csv", "json", "xml")
HTML_HINT = re.compile(r"<(!doctype\s+html|html|head|body|div|p|h[1-6]|article|section|table|ul|ol)\b")


@dataclass
class Sniffed:
    kind: str
    text: str = None
    encoding: str = ""
    warnings: list = field(default_factory=list)


def _decode(data, hint, warnings):
    if data.startswith(codecs.BOM_UTF8):
        return data.decode("utf-8-sig", errors="strict"), "utf-8-sig"
    if data.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        enc = "utf-32"
    elif data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        enc = "utf-16"
    else:
        enc = None
    if enc:
        try:
            return data.decode(enc), enc
        except UnicodeDecodeError:
            return None, ""
    head = data[:8192]
    if b"\x00" in head:
        return None, ""
    odd = sum(1 for b in head if b < 9 or 13 < b < 32 and b != 27)
    if head and odd / len(head) > 0.05:
        return None, ""
    try:
        return data.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        pass
    if hint:
        try:
            return data.decode(hint), hint
        except (LookupError, UnicodeDecodeError):
            raise MarkItDownError("INVALID_INPUT", "The supplied encoding hint cannot decode this input.")
    try:
        text = data.decode("cp1252")
    except UnicodeDecodeError:
        return None, ""
    warnings.append("ENCODING_FALLBACK_CP1252")
    return text, "cp1252"


def _inspect_container(data, policy):
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise MarkItDownError("UNSUPPORTED_FORMAT", "Container is corrupt or not a supported archive.")
    infos = zf.infolist()
    if len(infos) > policy["max_container_members"]:
        raise MarkItDownError("INPUT_TOO_LARGE", "Container has too many members.")
    expanded = sum(i.file_size for i in infos)
    if expanded > policy["max_expanded_bytes"] or expanded > max(len(data), 1) * policy["max_expansion_ratio"]:
        raise MarkItDownError("INPUT_TOO_LARGE", "Container expansion limits exceeded.")
    if any(i.flag_bits & 0x1 for i in infos):
        raise MarkItDownError("ENCRYPTED_INPUT", "Container members are encrypted.")
    names = {i.filename for i in infos}
    if any(n.startswith("_xmlsignatures/") or n.startswith("META-INF/signatures") for n in names):
        raise MarkItDownError("SIGNED_INPUT_REQUIRES_REVIEW", "Digitally signed input needs human review.")
    if "word/document.xml" in names:
        return "docx"
    if "ppt/presentation.xml" in names:
        return "pptx"
    if "xl/workbook.xml" in names:
        return "xlsx"
    if "mimetype" in names:
        mime = zf.read("mimetype")[:100]
        if mime.startswith(b"application/epub+zip"):
            return "epub"
        if mime.startswith(b"application/vnd.oasis.opendocument.text"):
            return "odt"
    raise MarkItDownError("UNSUPPORTED_FORMAT", "Archives are disabled; container type is unsupported.")


def sniff(data, filename, policy, encoding_hint=None):
    """Classify bytes. Raises a stable error for encrypted, signed, legacy, or unsupported inputs."""
    ext_kind = EXT_KIND.get(os.path.splitext(filename or "")[1].lower())
    warnings = []
    if not data:
        raise MarkItDownError("INVALID_INPUT", "Input is empty.")
    kind = None
    if data.startswith(b"%PDF-"):
        if b"/Encrypt" in data[-8192:] or b"/Encrypt" in data[:2048]:
            raise MarkItDownError("ENCRYPTED_INPUT", "Encrypted PDF input is not processed.")
        if b"/ByteRange" in data and b"/Sig" in data:
            raise MarkItDownError("SIGNED_INPUT_REQUIRES_REVIEW", "Digitally signed input needs human review.")
        kind = "pdf"
    elif data.startswith(b"PK\x03\x04"):
        kind = _inspect_container(data, policy)
    elif data.startswith(OLE_MAGIC):
        if ENCRYPTED_PACKAGE in data[:1 << 20]:
            raise MarkItDownError("ENCRYPTED_INPUT", "Encrypted Office input is not processed.")
        kind = "legacy_office"
    elif data.startswith(b"{\\rtf"):
        kind = "rtf"
    else:
        for sig, name in BINARY_SIGNATURES:
            if data.startswith(sig):
                raise MarkItDownError("UNSUPPORTED_FORMAT", "Detected " + name + " content; not a supported format.")
        text, enc = _decode(data, encoding_hint, warnings)
        if text is None:
            raise MarkItDownError("UNSUPPORTED_FORMAT", "Binary or undecodable content is not supported.")
        lead = text[:4096].lstrip().lower()
        kind = "txt"
        if lead.startswith("<?xml"):
            kind = "xml"
        elif lead.startswith("<"):
            kind = "html" if HTML_HINT.search(lead) else "xml"
        elif lead[:1] in ("{", "["):
            try:
                json.loads(text)
                kind = "json"
            except (ValueError, RecursionError):
                kind = "txt"
        elif ext_kind == "csv":
            kind = "csv"
        elif ext_kind == "md":
            kind = "md"
        if ext_kind == "csv" and kind == "txt":
            kind = "csv"
        if ext_kind and ext_kind != kind:
            warnings.append("EXTENSION_MISMATCH")
        return Sniffed(kind, text, enc, warnings)
    if ext_kind and ext_kind != kind:
        warnings.append("EXTENSION_MISMATCH")
    return Sniffed(kind, None, "", warnings)
