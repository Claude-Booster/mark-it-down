"""Manifest writer. Whitelisted fields only: no source text, prompts, URL queries, or full paths."""

import datetime
import json
import os
import secrets

from .models import VERSION
from .policy import policy_id


def _name(p):
    return os.path.basename(p or "")[:200]


def build_manifest(input_name, input_sha256, output_sha256, kind, byte_count, decisions, warnings,
                   signals, ai_report, policy, elapsed_ms, url_host=None, errors=None):
    ai_report = ai_report or {}
    return {
        "schema": "markitdown-manifest/1",
        "tool": {"name": "mark-it-down", "version": VERSION, "converter": "builtin-stdlib"},
        "run_id": secrets.token_hex(16),
        "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "input": {"name": _name(input_name), "host": url_host, "sha256": input_sha256, "bytes": byte_count},
        "output": {"sha256": output_sha256},
        "detected_format": kind,
        "decisions": list(decisions),
        "warnings": sorted(set(warnings)),
        "errors": list(errors or []),
        "quality": dict(signals or {}),
        "policy_id": policy_id(policy),
        "network_used": False,
        "redirects": 0,
        "ai": {
            "used": bool(ai_report.get("calls", 0)),
            "calls": ai_report.get("calls", 0),
            "accepted": ai_report.get("accepted", 0),
            "rejected": ai_report.get("rejected", 0),
            "tokens_in": ai_report.get("tokens_in", 0),
            "tokens_out": ai_report.get("tokens_out", 0),
        },
        "elapsed_ms": int(elapsed_ms),
    }


def dump_manifest(manifest):
    return (json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("utf-8")
