"""Path-root validation, no-follow reads that hash the opened descriptor, and atomic writes."""

import hashlib
import os
import re
import stat
import uuid

from .models import MarkItDownError

_O_BINARY = getattr(os, "O_BINARY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_CHUNK = 1 << 20


def _norm(p):
    return os.path.normcase(os.path.normpath(p))


def _is_link(p):
    if os.path.islink(p):
        return True
    junction = getattr(os.path, "isjunction", None)
    return bool(junction and junction(p))


def _clean(path):
    if not isinstance(path, str) or not path or any(ord(c) < 32 for c in path):
        raise MarkItDownError("INVALID_INPUT", "Path is empty or contains control characters.")
    if len(path) > 4096:
        raise MarkItDownError("INVALID_INPUT", "Path is too long.")


def resolve_within_roots(path, roots, base=None):
    """Return the absolute path if it lies inside one approved root, with no link below the root."""
    _clean(path)
    base = base or os.getcwd()
    candidate = os.path.abspath(path if os.path.isabs(path) else os.path.join(base, path))
    for root in roots:
        root_abs = os.path.abspath(root if os.path.isabs(root) else os.path.join(base, root))
        r, c = _norm(root_abs), _norm(candidate)
        try:
            inside = os.path.commonpath([r, c]) == r
        except ValueError:
            inside = False
        if not inside:
            continue
        rel = os.path.relpath(candidate, root_abs)
        cur = root_abs
        for part in [p for p in rel.split(os.sep) if p and p != "."]:
            if part == "..":
                raise MarkItDownError("PATH_OUTSIDE_ROOT", "Path escapes the approved root.")
            cur = os.path.join(cur, part)
            if os.path.lexists(cur) and _is_link(cur):
                raise MarkItDownError("SYMLINK_REJECTED", "Symbolic links and junctions are rejected.")
        real_root, real_cand = _norm(os.path.realpath(root_abs)), _norm(os.path.realpath(candidate))
        try:
            real_inside = os.path.commonpath([real_root, real_cand]) == real_root
        except ValueError:
            real_inside = False
        if not real_inside:
            raise MarkItDownError("PATH_OUTSIDE_ROOT", "Resolved path leaves the approved root.")
        return candidate
    raise MarkItDownError("PATH_OUTSIDE_ROOT", "Path is outside every approved root.")


def read_input(path, roots, max_bytes):
    """Open without following links, check type and size on the descriptor, hash the bytes read."""
    full = resolve_within_roots(path, roots)
    try:
        fd = os.open(full, os.O_RDONLY | _O_BINARY | _O_NOFOLLOW)
    except OSError:
        raise MarkItDownError("INVALID_INPUT", "Input could not be opened.")
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise MarkItDownError("INVALID_INPUT", "Input is not a regular file.")
        if info.st_size > max_bytes:
            raise MarkItDownError("INPUT_TOO_LARGE", "Input exceeds the configured byte limit.")
        digest = hashlib.sha256()
        parts = []
        total = 0
        while True:
            chunk = os.read(fd, _CHUNK)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise MarkItDownError("INPUT_TOO_LARGE", "Input exceeds the configured byte limit.")
            digest.update(chunk)
            parts.append(chunk)
    finally:
        os.close(fd)
    return full, b"".join(parts), digest.hexdigest()


def sanitize_stem(name):
    stem = os.path.splitext(os.path.basename(name))[0]
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", stem).strip("._")[:100]
    return stem or "document"


def default_output_path(input_full):
    return os.path.join(os.path.dirname(input_full), sanitize_stem(input_full) + ".md")


def manifest_path_for(output_full):
    return os.path.splitext(output_full)[0] + ".markitdown.json"


def commit_outputs(items, roots, overwrite, approved, source_full=None):
    """Atomically write [(path, bytes), ...]. Validates every destination before any write."""
    plan = []
    for dest, data in items:
        full = resolve_within_roots(dest, roots)
        if source_full and _norm(full) == _norm(source_full):
            raise MarkItDownError("INVALID_INPUT", "Output must differ from the source file.")
        if os.path.lexists(full):
            if _is_link(full) or not os.path.isfile(full):
                raise MarkItDownError("SYMLINK_REJECTED", "Output destination is not a regular file.")
            if overwrite == "never" or not approved:
                raise MarkItDownError("OUTPUT_EXISTS", "Output exists; overwrite needs policy and explicit approval.")
        if not os.path.isdir(os.path.dirname(full)):
            raise MarkItDownError("INVALID_INPUT", "Output directory does not exist.")
        plan.append((full, data))
    staged = []
    try:
        for full, data in plan:
            tmp = os.path.join(os.path.dirname(full), ".mid-" + uuid.uuid4().hex + ".tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_BINARY, 0o600)
            staged.append((tmp, full))
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
        for tmp, full in staged:
            os.replace(tmp, full)
        staged = []
    finally:
        for tmp, _ in staged:
            try:
                os.remove(tmp)
            except OSError:
                pass
    return [full for full, _ in plan]
