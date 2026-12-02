"""A small, strict RFC 3986 splitter and resolver. Pure string handling; it never opens a connection."""

import re
from collections import namedtuple

Parts = namedtuple("Parts", "scheme netloc path query fragment")
_RFC = re.compile(r"^(?:([A-Za-z][A-Za-z0-9+.-]*):)?(?://([^/?#]*))?([^?#]*)(?:\?([^#]*))?(?:#(.*))?$", re.S)
_PORT = re.compile(r"^[0-9]{1,5}$")


def split(url):
    """Return Parts. netloc is None when the reference has no authority component."""
    m = _RFC.match(url)
    scheme, netloc, path, query, fragment = m.groups()
    return Parts((scheme or "").lower(), netloc, path or "", query, fragment)


def unsplit(p):
    out = ""
    if p.scheme:
        out += p.scheme + ":"
    if p.netloc is not None:
        out += "//" + p.netloc
    out += p.path
    if p.query is not None:
        out += "?" + p.query
    if p.fragment is not None:
        out += "#" + p.fragment
    return out


def hostinfo(netloc):
    """Return (userinfo, host, port). Raises ValueError on any ambiguity."""
    userinfo = None
    hostport = netloc
    if "@" in netloc:
        userinfo, _, hostport = netloc.rpartition("@")
    port = None
    if hostport.startswith("["):
        end = hostport.find("]")
        if end < 0:
            raise ValueError("unterminated bracket")
        host, rest = hostport[1:end], hostport[end + 1:]
        if rest:
            if not rest.startswith(":"):
                raise ValueError("junk after bracket")
            port_text = rest[1:]
        else:
            port_text = ""
    else:
        host, sep, port_text = hostport.partition(":")
        if ":" in port_text:
            raise ValueError("too many colons")
    if port_text:
        if not _PORT.match(port_text) or int(port_text) > 65535:
            raise ValueError("bad port")
        port = int(port_text)
    return userinfo, host.lower(), port


def _remove_dots(path):
    out = []
    for seg in path.split("/"):
        if seg == "..":
            if len(out) > 1:
                out.pop()
        elif seg != ".":
            out.append(seg)
    if path.split("/")[-1] in (".", ".."):
        out.append("")
    return "/".join(out)


def join(base, ref):
    """Resolve a reference against a base (RFC 3986 section 5.2.2)."""
    b, r = split(base), split(ref)
    if r.scheme:
        return unsplit(Parts(r.scheme, r.netloc, _remove_dots(r.path), r.query, r.fragment))
    if r.netloc is not None:
        return unsplit(Parts(b.scheme, r.netloc, _remove_dots(r.path), r.query, r.fragment))
    if r.path == "":
        return unsplit(Parts(b.scheme, b.netloc, b.path, r.query if r.query is not None else b.query, r.fragment))
    if r.path.startswith("/"):
        path = _remove_dots(r.path)
    else:
        if b.netloc is not None and b.path == "":
            merged = "/" + r.path
        else:
            merged = b.path[: b.path.rfind("/") + 1] + r.path
        path = _remove_dots(merged)
    return unsplit(Parts(b.scheme, b.netloc, path, r.query, r.fragment))


def drop_query_params(query, is_dropped):
    """Remove raw key=value pairs whose lowercase key satisfies is_dropped. Returns the new query or None."""
    kept = [pair for pair in query.split("&") if pair and not is_dropped(pair.split("=", 1)[0].lower())]
    return "&".join(kept) if kept else None
