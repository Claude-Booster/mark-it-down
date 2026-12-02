"""Optional Microsoft MarkItDown adapter (DOCX, PDF, PPTX, XLSX, ODT, EPUB, RTF).

Not part of this build. The third-party package is deliberately not imported, so the
skill stays stdlib only and nothing is fetched at runtime. A policy-approved deployment
may replace this module with an adapter that uses only the narrow local or stream
conversion calls, with plugins disabled. Until then every request fails closed.
"""

from ..models import MarkItDownError

SUPPORTED = ("docx", "pdf", "pptx", "xlsx", "odt", "epub", "rtf")


def convert(kind, data, options=None):
    raise MarkItDownError(
        "DEPENDENCY_UNAVAILABLE",
        "The " + kind + " adapter is optional and not installed in this build. "
        "Provision an approved, hash-locked converter or pre-convert the file to text or HTML.",
    )
