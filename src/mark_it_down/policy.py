"""Policy loading and validation. Fail closed on unknown keys, wildcards, parent paths, unbounded values."""

import copy
import hashlib
import json
import os

from .models import MarkItDownError

DEFAULTS_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "config", "defaults.yaml")

# Hard ceilings: enterprise policy may lower a limit but never raise it above these.
HARD_MAX = {
    "max_input_bytes": 1 << 30,
    "max_pages": 100000,
    "max_output_bytes": 1 << 30,
    "max_container_members": 100000,
    "max_expansion_ratio": 1000,
    "max_expanded_bytes": 4 << 30,
    "min_main_content_chars": 100000,
    "network.max_response_bytes": 100 << 20,
    "max_work_units": 50_000_000,
    "max_seconds": 600,
    "network.connect_timeout_seconds": 60,
    "network.total_timeout_seconds": 300,
    "ocr.max_workers": 16,
    "ocr.max_memory_mb": 65536,
    "ocr.max_seconds": 3600,
    "ai.max_requests": 12,
    "ai.max_input_tokens_per_request": 4000,
    "ai.max_output_tokens_per_request": 1500,
    "ai.max_input_tokens_per_document": 20000,
    "ai.max_output_tokens_per_document": 8000,
    "quality.max_table_columns": 200,
    "quality.max_table_rows": 100000,
}
ZERO_OK = {"max_archive_members", "cache.ttl_seconds", "ocr.max_workers", "network.max_redirects"}
OVERWRITE_MODES = ("never", "ask", "replace-with-approval")


def _fail(msg):
    raise MarkItDownError("INVALID_INPUT", "Policy rejected: " + msg)


def _scalar(text):
    t = text.strip()
    if t == "":
        return ""
    if t[0] == t[-1] and t[0] in "\"'" and len(t) >= 2:
        return t[1:-1]
    if t in ("true", "false"):
        return t == "true"
    try:
        return int(t)
    except ValueError:
        pass
    try:
        return float(t)
    except ValueError:
        return t


def parse_simple_yaml(text):
    """Parse the restricted YAML subset used by the policy file."""
    root = {}
    stack = [(0, root)]
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if indent % 2 or "\t" in raw[:indent + 1]:
            _fail("bad indentation")
        line = raw.strip()
        if ":" not in line:
            _fail("expected key: value")
        key, _, value = line.partition(":")
        key = key.strip()
        while stack and stack[-1][0] > indent:
            stack.pop()
        if not stack or stack[-1][0] != indent:
            _fail("inconsistent nesting")
        target = stack[-1][1]
        if key in target:
            _fail("duplicate key")
        value = value.strip()
        if value == "":
            child = {}
            target[key] = child
            stack.append((indent + 2, child))
        elif value.startswith("["):
            if not value.endswith("]"):
                _fail("unterminated list")
            inner = value[1:-1].strip()
            target[key] = [] if not inner else [_scalar(p) for p in inner.split(",")]
        else:
            target[key] = _scalar(value)
    return root


def _load_defaults():
    try:
        with open(DEFAULTS_PATH, "r", encoding="utf-8") as fh:
            return parse_simple_yaml(fh.read())
    except OSError:
        raise MarkItDownError("INVALID_INPUT", "Policy defaults file is missing; refusing to run.")


def _merge(base, override, prefix=""):
    out = copy.deepcopy(base)
    for key, val in override.items():
        path = prefix + key
        if key not in base:
            _fail("unknown key " + path)
        if isinstance(base[key], dict):
            if not isinstance(val, dict):
                _fail("expected a mapping at " + path)
            out[key] = _merge(base[key], val, path + ".")
        else:
            out[key] = val
    return out


def _check_value(path, default, value):
    if isinstance(default, bool):
        if not isinstance(value, bool):
            _fail(path + " must be true or false")
    elif isinstance(default, int):
        if isinstance(value, bool) or not isinstance(value, int):
            _fail(path + " must be an integer")
        low = 0 if path in ZERO_OK else 1
        if value < low:
            _fail(path + " must be bounded and positive")
        cap = HARD_MAX.get(path)
        if cap is not None and value > cap:
            _fail(path + " exceeds the hard ceiling")
    elif isinstance(default, float):
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= 1:
            _fail(path + " must be a ratio between 0 and 1")
    elif isinstance(default, str):
        if not isinstance(value, str):
            _fail(path + " must be text")
        if "://" in value or any(ord(c) < 32 for c in value):
            _fail(path + " must not hold an endpoint or control characters")
    elif isinstance(default, list):
        if not isinstance(value, list):
            _fail(path + " must be a list")
        for item in value:
            if isinstance(item, str):
                if "*" in item or any(ord(c) < 32 for c in item):
                    _fail(path + " must not contain wildcards or control characters")
            elif isinstance(item, bool) or not isinstance(item, int):
                _fail(path + " has an invalid item")


def _validate(cfg, defaults, prefix=""):
    for key, default in defaults.items():
        path = prefix + key
        value = cfg[key]
        if isinstance(default, dict):
            _validate(value, default, path + ".")
        elif path in ("allowed_input_roots", "allowed_output_roots"):
            _check_value(path, default, value)
            if not value:
                _fail(path + " must not be empty")
            for root in value:
                if not isinstance(root, str) or not root:
                    _fail(path + " has an invalid root")
                parts = root.replace("\\", "/").split("/")
                if ".." in parts:
                    _fail(path + " must not contain parent segments")
        else:
            _check_value(path, default, value)


def _semantic_checks(cfg):
    if cfg["overwrite"] not in OVERWRITE_MODES:
        _fail("overwrite mode is not recognised")
    if cfg["max_archive_members"] != 0:
        _fail("recursive archives are disabled in version 1")
    net = cfg["network"]
    if net["max_redirects"] > 3:
        _fail("network.max_redirects must be at most 3")
    for port in net["allowed_ports"]:
        if not isinstance(port, int) or not 1 <= port <= 65535:
            _fail("network.allowed_ports has an invalid port")
    for dom in net["allowed_domains"]:
        if not isinstance(dom, str) or not dom or "/" in dom or ":" in dom or dom.startswith("."):
            _fail("network.allowed_domains entries must be bare host names")
    if cfg["ai"]["enabled"] and not (cfg["ai"]["provider_alias"] and cfg["ai"]["model_alias"]):
        _fail("ai.enabled requires provider and model aliases")


def load_policy(path=None):
    """Return a validated policy dict. `path` optionally names a policy file overriding defaults."""
    defaults = _load_defaults()
    cfg = defaults
    if path is not None:
        try:
            with open(path, "r", encoding="utf-8") as fh:
                override = parse_simple_yaml(fh.read(1 << 20))
        except (OSError, UnicodeError):
            raise MarkItDownError("INVALID_INPUT", "Policy file could not be read.")
        cfg = _merge(defaults, override)
    return validate_policy(cfg)


def validate_policy(cfg):
    defaults = _load_defaults()
    cfg = _merge(defaults, cfg)
    _validate(cfg, defaults)
    _semantic_checks(cfg)
    return cfg


def policy_id(cfg):
    blob = json.dumps(cfg, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "sha256:" + hashlib.sha256(blob).hexdigest()[:16]
