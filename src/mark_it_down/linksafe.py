"""Linear-time Markdown link and raw-HTML safety: escaping, scrubbing, and detection.

The same scanners serve two jobs. On Markdown input they remove blocked constructs. On finished
output they count what is left, so any blocked link or raw tag fails validation.
Every scan is a single pass or bounded recursion; no nested quantifiers.
"""

import html as _html
import re

MAX_DEPTH = 24
MAX_TAG = 5000
_ESC = re.compile(r"([\\<\[\]])")
_BSL = re.compile(r"\\([!-/:-@\[-`{-~])")
_SPECIAL = re.compile(r"[\\\[]")
_AUTOLINK = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]{1,31}:[^\s<>]*$")
_EMAIL = re.compile(r"^[^\s<>@\\]+@[^\s<>@\\]+$")
_TAG = re.compile(r"^(?:/?[A-Za-z][^\s/<>\x00]*(?:[\s/\x00][^<>]*)?/?|![A-Za-z][^<>]*|\?[^<>]*\?)$")


def escape_text(s):
    """Escape characters that can start raw HTML, an autolink, or a link/definition."""
    return _ESC.sub(r"\\\1", s)


def _escaped(s, i):
    """True when the character at i is preceded by an odd number of backslashes."""
    n = 0
    while i - 1 - n >= 0 and s[i - 1 - n] == "\\":
        n += 1
    return n % 2 == 1


def _mask(s):
    """Bytearray marking positions inside inline code spans (linear)."""
    n = len(s)
    mask = bytearray(n)
    runs, i = [], 0
    while i < n:
        c = s[i]
        if c == "\\":
            i += 2
        elif c == "`":
            j = i
            while j < n and s[j] == "`":
                j += 1
            runs.append((i, j - i))
            i = j
        else:
            i += 1
    nxt, last = [None] * len(runs), {}
    for idx in range(len(runs) - 1, -1, -1):
        nxt[idx] = last.get(runs[idx][1])
        last[runs[idx][1]] = idx
    idx = 0
    while idx < len(runs):
        j = nxt[idx]
        if j is None:
            idx += 1
            continue
        start, end = runs[idx][0], runs[j][0] + runs[j][1]
        mask[start:end] = b"\x01" * (end - start)
        idx = j + 1
    return mask


def _pairs(s, mask):
    pairs, stack, i, n = {}, [], 0, len(s)
    while i < n:
        if mask[i]:
            i += 1
            continue
        c = s[i]
        if c == "\\":
            i += 2
            continue
        if c == "[":
            stack.append(i)
        elif c == "]" and stack:
            pairs[stack.pop()] = i
        i += 1
    return pairs


def _neutralize(s):
    mask = _mask(s)
    out, i, n = [], 0, len(s)
    while i < n:
        c = s[i]
        if mask[i]:
            out.append(c)
        elif c == "\\":
            out.append(s[i:i + 2])
            i += 1
        elif c in "[]":
            out.append("\\" + c)
        else:
            out.append(c)
        i += 1
    return "".join(out)


def _skip_ws(s, i):
    n = len(s)
    while i < n:
        c = s[i]
        if c in " \t":
            i += 1
        elif c == "\n":
            i += 1
            while i < n and s[i] in " \t>":
                i += 1
        else:
            break
    return i


EXCEEDED = "exceeded"


def _parse_dest(s, k, state):
    """Parse an inline link tail starting at '('. Returns (dest, end), None, or EXCEEDED."""
    n = len(s)
    if state["work"] > state["limit"]:
        return EXCEEDED
    i = _skip_ws(s, k + 1)
    if i >= n:
        return None
    if s[i] == "<":
        j = i + 1
        while j < n and s[j] not in "<>\n":
            j += 2 if s[j] == "\\" else 1
        if j >= n or s[j] != ">":
            return None
        dest, i = s[i + 1:j], j + 1
    else:
        depth, j = 0, i
        while j < n:
            ch = s[j]
            if ch == "\\":
                j += 2
                continue
            if ch in " \t\n" or ord(ch) < 32:
                break
            if j - i > 4000:
                state["work"] += j - i
                return EXCEEDED
            if ch == "(":
                depth += 1
            elif ch == ")":
                if depth == 0:
                    break
                depth -= 1
            j += 1
        state["work"] += j - i
        if depth != 0:
            return None
        dest, i = s[i:j], j
    i2 = _skip_ws(s, i)
    if i2 < n and i2 > i and s[i2] in "\"'(":
        close = ")" if s[i2] == "(" else s[i2]
        j = i2 + 1
        while j < n and s[j] != close:
            j += 2 if s[j] == "\\" else 1
            if j - i2 > 4000:
                return None
        if j >= n:
            return None
        i2 = _skip_ws(s, j + 1)
    if i2 < n and s[i2] == ")":
        return dest, i2 + 1
    return None


def decode_dest(dest):
    d = dest[1:-1] if dest.startswith("<") and dest.endswith(">") else dest
    return _html.unescape(_BSL.sub(r"\1", d))


def scrub_links(s, ok, counters, depth=0, state=None):
    """Replace inline links whose destination fails ok() with their text (images are dropped)."""
    if "[" not in s:
        return s
    if state is None:
        state = {"work": 0, "limit": 8 * len(s) + 20000}
    if depth > MAX_DEPTH:
        return _neutralize(s)
    mask = _mask(s)
    pairs = _pairs(s, mask)
    out, i, n = [], 0, len(s)
    while i < n:
        m = _SPECIAL.search(s, i)
        if not m:
            out.append(s[i:])
            break
        idx = m.start()
        out.append(s[i:idx])
        if mask[idx]:
            out.append(s[idx])
            i = idx + 1
            continue
        if s[idx] == "\\":
            out.append(s[idx:idx + 2])
            i = idx + 2
            continue
        j = pairs.get(idx)
        if j is None:
            out.append("[")
            i = idx + 1
            continue
        inner = scrub_links(s[idx + 1:j], ok, counters, depth + 1, state)
        k = j + 1
        parsed = _parse_dest(s, k, state) if k < n and s[k] == "(" else None
        if parsed == EXCEEDED:
            counters["blocked"] = counters.get("blocked", 0) + 1
            out.append("\\[" + inner + "\\]")
            i = j + 1
            continue
        if parsed is not None:
            dest, end = parsed
            if ok(decode_dest(dest)):
                out.append("[" + inner + "]" + s[k:end])
            else:
                counters["blocked"] = counters.get("blocked", 0) + 1
                bang = idx > 0 and s[idx - 1] == "!" and not _escaped(s, idx - 1) and not mask[idx - 1]
                if bang and out and out[-1].endswith("!"):
                    out[-1] = out[-1][:-1]
                    out.append("")
                else:
                    out.append(inner)
            i = end
            continue
        out.append("[" + inner + "]")
        i = j + 1
    return "".join(out)


def _strip_prefix(line):
    i, n = 0, len(line)
    for _ in range(24):
        j = i
        while j < n and line[j] in " \t":
            j += 1
        if j < n and line[j] == ">":
            i = j + 1
            continue
        if j + 1 < n and line[j] in "-*+" and line[j + 1] in " \t":
            i = j + 2
            continue
        k = j
        while k < n and line[k].isascii() and line[k].isdigit() and k - j < 9:
            k += 1
        if k > j and k + 1 < n and line[k] in ".)" and line[k + 1] in " \t":
            i = k + 2
            continue
        return j
    return i


def _def_head(line):
    i, n = _strip_prefix(line), len(line)
    if i >= n or line[i] != "[" or line[i + 1:i + 2] == "^":
        return None
    j = i + 1
    while j < n and j - i < 1000:
        if line[j] == "\\":
            j += 2
        elif line[j] == "]":
            break
        else:
            j += 1
    if j < n and line[j] == "]" and line[j + 1:j + 2] == ":":
        return j + 2
    return None


def _first_dest(text):
    text = text.strip()
    if text.startswith("<"):
        end = text.find(">")
        return text[: end + 1] if end > 0 else text.split()[0]
    return text.split()[0] if text else ""


def scrub_definitions(s, ok, counters):
    """Drop link reference definitions whose destination is blocked (also in quotes and lists)."""
    if "]:" not in s:
        return s
    lines = s.split("\n")
    out, i = [], 0
    while i < len(lines):
        line = lines[i]
        head = _def_head(line) if "]:" in line else None
        if head is None:
            out.append(line)
            i += 1
            continue
        rest = line[head:]
        used = 1
        if not rest.strip() and i + 1 < len(lines):
            nxt = lines[i + 1]
            rest = nxt[_strip_prefix(nxt):]
            used = 2
        if ok(decode_dest(_first_dest(rest))):
            out.extend(lines[i:i + used])
        else:
            counters["blocked"] = counters.get("blocked", 0) + 1
        i += used
    return "\n".join(out)


def strip_html(s, ok, counters):
    """Remove raw HTML tags (text between them stays) and autolinks that fail ok()."""
    if "<" not in s:
        return s
    mask = _mask(s)
    out, i, n, gt = [], 0, len(s), -1
    while True:
        j = s.find("<", i)
        if j < 0:
            out.append(s[i:])
            break
        if mask[j] or _escaped(s, j):
            out.append(s[i:j + 1])
            i = j + 1
            continue
        if gt <= j:
            gt = s.find(">", j + 1)
            if gt < 0:
                out.append(s[i:])
                break
        inner = s[j + 1:gt]
        if len(inner) > MAX_TAG or "<" in inner:
            out.append(s[i:j + 1])
            i = j + 1
            continue
        if _AUTOLINK.match(inner):
            if ok(decode_dest(inner)):
                out.append(s[i:gt + 1])
            else:
                counters["blocked"] = counters.get("blocked", 0) + 1
                out.append(s[i:j])
            i = gt + 1
            continue
        if _EMAIL.match(inner):
            out.append(s[i:gt + 1])
            i = gt + 1
            continue
        if _TAG.match(inner):
            counters["html"] = counters.get("html", 0) + 1
            out.append(s[i:j])
            i = gt + 1
            continue
        out.append(s[i:j + 1])
        i = j + 1
    return "".join(out)


def sanitize_text(s, ok, counters):
    """HTML strip, definition scrub, then link scrub on one non-fenced segment, until stable.

    Removing one construct can change how code spans pair up, so repeat (bounded) until nothing moves."""
    for _ in range(5):
        before = s
        s = strip_html(s, ok, counters)
        s = scrub_definitions(s, ok, counters)
        s = scrub_links(s, ok, counters)
        if s == before:
            break
    return s
