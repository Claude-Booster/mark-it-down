"""Optional Docling adapter (layout fallback and local OCR). Not imported; fails closed.

Docling and its models must be pre-provisioned and pinned by the adopting enterprise.
This build never downloads models and never calls a cloud OCR service.
"""

from ..models import MarkItDownError


def convert(kind, data, ocr_languages=None):
    if ocr_languages:
        raise MarkItDownError("OCR_UNAVAILABLE", "Local OCR is not provisioned in this build; there is no cloud fallback.")
    raise MarkItDownError(
        "DEPENDENCY_UNAVAILABLE",
        "The layout fallback adapter is optional and not installed in this build.",
    )
