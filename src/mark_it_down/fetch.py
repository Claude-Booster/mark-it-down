"""URL mode, validation only.

This build contains no network transport. It validates a URL, classifies supplied resolved
addresses, and produces an immutable FetchPlan that a separately approved transport could
use. fetch_url() always raises (NETWORK_DISABLED, or a URL validation code when network is enabled)
and opens no connection.
"""

import ipaddress
import re
from dataclasses import dataclass

from . import urlparts
from .models import MarkItDownError

ALLOWED_CONTENT_TYPES = ("text/html", "application/xhtml+xml", "text/plain")
_NUMERIC_TLD = re.compile(r"^(0x[0-9a-f]*|[0-9]+)$", re.I)
_EXTRA_BLOCKED = tuple(ipaddress.ip_network(n) for n in (
    "100.64.0.0/10", "192.0.0.0/24", "198.18.0.0/15", "64:ff9b:1::/48", "100::/64",
))


@dataclass(frozen=True)
class FetchPlan:
    url: str
    host: str
    port: int
    path_and_query: str
    pinned_addresses: tuple
    sni_host: str


def _err(code, msg):
    raise MarkItDownError(code, msg)


def classify_address(text):
    """Return a block reason string for a non-global address, or None when it is globally routable."""
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        _err("SSRF_BLOCKED", "Resolved address is not a valid IP literal.")
    if addr.version == 6:
        if addr.ipv4_mapped is not None:
            return "ipv4-mapped"
        packed = addr.packed
        if packed[:12] == bytes.fromhex("0064ff9b0000000000000000"):
            inner = classify_address(str(ipaddress.IPv4Address(packed[12:])))
            return "nat64:" + str(inner) if inner else "nat64-embedded"
        if packed[:2] == b"\x20\x02":
            inner = classify_address(str(ipaddress.IPv4Address(packed[2:6])))
            return "6to4:" + inner if inner else None
    for net in _EXTRA_BLOCKED:
        if addr.version == net.version and addr in net:
            return "special-use"
    if addr.is_loopback:
        return "loopback"
    if addr.is_unspecified:
        return "unspecified"
    if addr.is_multicast:
        return "multicast"
    if addr.is_link_local:
        return "link-local"
    if addr.is_private:
        return "private"
    if addr.is_reserved:
        return "reserved"
    if not addr.is_global:
        return "non-global"
    return None


def parse_url(url, policy):
    """Validate syntax and policy for a candidate URL. Returns (host, port, path_and_query)."""
    net = policy["network"]
    if not isinstance(url, str) or not url or len(url) > 2048:
        _err("URL_NOT_ALLOWED", "URL is empty or too long.")
    if any(ord(c) < 33 or ord(c) == 127 or c == "\\" for c in url):
        _err("URL_NOT_ALLOWED", "URL contains control characters, spaces, or backslashes.")
    parts = urlparts.split(url)
    scheme = parts.scheme
    if scheme != "https" and (net["https_only"] or scheme != "http"):
        _err("URL_NOT_ALLOWED", "Only HTTPS URLs are accepted.")
    if parts.netloc is None:
        _err("URL_NOT_ALLOWED", "URL has no authority component.")
    try:
        userinfo, host, port = urlparts.hostinfo(parts.netloc)
    except ValueError:
        _err("URL_NOT_ALLOWED", "URL could not be parsed unambiguously.")
    if userinfo is not None or "@" in parts.netloc:
        _err("URL_NOT_ALLOWED", "Credentials in URLs are rejected.")
    if parts.fragment is not None or "#" in url:
        _err("URL_NOT_ALLOWED", "Fragments are rejected for fetch.")
    if not host or "%" in host:
        _err("URL_NOT_ALLOWED", "URL has no usable host.")
    try:
        host = host.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError:
        _err("URL_NOT_ALLOWED", "Host name is not valid.")
    effective_port = port if port is not None else (443 if scheme == "https" else 80)
    if effective_port not in net["allowed_ports"]:
        _err("URL_NOT_ALLOWED", "Port is not allowed.")
    try:
        ipaddress.ip_address(host)
        is_literal = True
    except ValueError:
        is_literal = False
    if not is_literal and _NUMERIC_TLD.match(host.rsplit(".", 1)[-1]):
        _err("SSRF_BLOCKED", "Alternate numeric IP encodings are blocked.")
    if is_literal:
        reason = classify_address(host)
        if reason:
            _err("SSRF_BLOCKED", "Destination address class is blocked: " + reason)
    allow = net["allowed_domains"]
    if allow and not any(host == d or host.endswith("." + d) for d in allow):
        _err("URL_NOT_ALLOWED", "Host is not on the approved domain list.")
    if host == "localhost" or host.endswith((".localhost", ".local", ".internal")):
        _err("SSRF_BLOCKED", "Local host names are blocked.")
    pq = (parts.path or "/") + ("?" + parts.query if parts.query else "")
    if not pq.startswith("/"):
        _err("URL_NOT_ALLOWED", "URL path is not absolute.")
    return host, effective_port, pq


def _check_addresses(addresses):
    if not addresses:
        _err("SSRF_BLOCKED", "No resolved addresses were supplied.")
    for a in addresses:
        reason = classify_address(a)
        if reason:
            _err("SSRF_BLOCKED", "Resolved address class is blocked: " + reason)


def plan_request(url, resolved_addresses, policy):
    """Validate the URL and every resolved address; return an immutable plan pinned to them."""
    if not policy["network"]["enabled"]:
        _err("NETWORK_DISABLED", "Network access is disabled by policy.")
    host, port, pq = parse_url(url, policy)
    _check_addresses(list(resolved_addresses))
    return FetchPlan(url, host, port, pq, tuple(sorted(set(resolved_addresses))), host)


def revalidate(plan, new_addresses):
    """Re-check addresses before a retry. Any drift or blocked address is treated as rebinding."""
    _check_addresses(list(new_addresses))
    if tuple(sorted(set(new_addresses))) != plan.pinned_addresses:
        _err("SSRF_BLOCKED", "Resolved addresses changed since validation (possible DNS rebinding).")


def validate_redirect(plan, location, hop, resolved_addresses, policy):
    """Validate a redirect hop with the full URL checks. Redirects are off unless policy raises the cap."""
    if hop > policy["network"]["max_redirects"]:
        _err("REDIRECT_BLOCKED", "Redirects exceed the configured limit.")
    target = urlparts.join(plan.url, location)
    if urlparts.split(plan.url).scheme == "https" and urlparts.split(target).scheme != "https":
        _err("REDIRECT_BLOCKED", "HTTPS downgrade redirect refused.")
    return plan_request(target, resolved_addresses, policy)


def build_request_headers(plan):
    """Minimal GET headers: no cookies, auth, referer, body, or compression."""
    return {"Host": plan.host, "Accept": "text/html,application/xhtml+xml,text/plain;q=0.8",
            "Accept-Encoding": "identity", "User-Agent": "mark-it-down/1.0"}


def validate_response(status, headers, declared_length, policy):
    """Check status line facts and headers before reading a body."""
    h = {k.lower(): v for k, v in headers.items()}
    if 300 <= status < 400:
        _err("REDIRECT_BLOCKED", "Redirect response must go through validate_redirect.")
    if status < 200 or status >= 300:
        _err("INVALID_INPUT", "Remote server did not return success.")
    ctype = h.get("content-type", "").split(";")[0].strip().lower()
    if ctype not in ALLOWED_CONTENT_TYPES:
        _err("UNSUPPORTED_FORMAT", "Remote content type is not an allowed text type.")
    if h.get("content-encoding", "identity").strip().lower() not in ("", "identity"):
        _err("UNSUPPORTED_FORMAT", "Compressed responses are refused.")
    cap = policy["network"]["max_response_bytes"]
    if declared_length is not None and declared_length > cap:
        _err("REMOTE_TOO_LARGE", "Declared response size exceeds the cap.")
    return ctype


def check_streamed_size(total_so_far, policy):
    if total_so_far > policy["network"]["max_response_bytes"]:
        _err("REMOTE_TOO_LARGE", "Response body exceeded the byte cap while streaming.")


def fetch_url(url, policy):
    """No transport exists in this build: always fail closed."""
    if not policy["network"]["enabled"]:
        _err("NETWORK_DISABLED", "Network access is disabled by policy.")
    parse_url(url, policy)
    _err("NETWORK_DISABLED", "This build has no network transport; supply approved page bytes to the HTML pipeline instead.")
