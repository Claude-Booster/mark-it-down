"""Placeholder for the single policy-approved model adapter.

This build contains no model client. The adapter contract is: accept one RepairRequest
(see repair.py) and return one RepairResult. It never receives a path, a network handle,
or conversation context. Deployments inject their own callable; the CLI injects none, so
any needed repair is refused with AI_NOT_APPROVED.
"""

from ..models import MarkItDownError


def repair(request):
    raise MarkItDownError("AI_NOT_APPROVED", "No approved model adapter is configured in this build.")
