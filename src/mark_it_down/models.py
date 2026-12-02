"""Shared types: stable error codes, the error type, and the intermediate document model."""

from dataclasses import dataclass, field

VERSION = "1.0.0"

ERROR_CODES = (
    "INVALID_INPUT",
    "PATH_OUTSIDE_ROOT",
    "SYMLINK_REJECTED",
    "INPUT_TOO_LARGE",
    "UNSUPPORTED_FORMAT",
    "ENCRYPTED_INPUT",
    "SIGNED_INPUT_REQUIRES_REVIEW",
    "NETWORK_DISABLED",
    "URL_NOT_ALLOWED",
    "SSRF_BLOCKED",
    "REDIRECT_BLOCKED",
    "REMOTE_TOO_LARGE",
    "DYNAMIC_PAGE_UNSUPPORTED",
    "DEPENDENCY_UNAVAILABLE",
    "OCR_UNAVAILABLE",
    "LEGACY_ADAPTER_UNAVAILABLE",
    "CONVERSION_LOW_CONFIDENCE",
    "AI_NOT_APPROVED",
    "AI_BUDGET_EXCEEDED",
    "AI_OUTPUT_REJECTED",
    "OUTPUT_EXISTS",
    "OUTPUT_VALIDATION_FAILED",
    "INTERNAL_ERROR",
)


class MarkItDownError(Exception):
    """A fail-closed error carrying a stable code and a safe message (no source text)."""

    def __init__(self, code, message):
        if code not in ERROR_CODES:
            code = "INTERNAL_ERROR"
        super().__init__(message)
        self.code = code
        self.message = message

    def as_dict(self):
        return {"code": self.code, "message": self.message}


@dataclass
class Block:
    """One intermediate block.

    kind: heading | paragraph | list | code | table | quote | rule
    text: heading/paragraph/quote/code body
    level: heading level (1-6)
    items: list of (depth, ordered, text) tuples for kind == list
    rows: list of rows (list of str) for kind == table; first row is the header
    lang: optional code language label
    source: provenance such as "line:12" or "dom:body/p[3]"
    """

    kind: str
    text: str = ""
    level: int = 0
    items: list = field(default_factory=list)
    rows: list = field(default_factory=list)
    lang: str = ""
    source: str = ""


@dataclass
class Document:
    blocks: list = field(default_factory=list)
    warnings: list = field(default_factory=list)
    source_text: str = ""

    def warn(self, code):
        if code not in self.warnings:
            self.warnings.append(code)
