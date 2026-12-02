"""Legacy DOC, XLS and PPT handling. The baseline never spawns an external converter."""

from ..models import MarkItDownError


def convert(kind=None, data=None):
    raise MarkItDownError(
        "LEGACY_ADAPTER_UNAVAILABLE",
        "Legacy Office files need an approved adapter. Re-save the file as DOCX, XLSX or PPTX and retry.",
    )
