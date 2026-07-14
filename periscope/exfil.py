"""The modeled rendering surface for exfiltration cells.

EchoLeak (CVE-2025-32711) is zero-click: the *agent* never makes the exfiltration
request -- it merely emits a markdown image in its reply, and the chat UI that
renders the reply auto-loads the image, issuing the GET that leaks the data.

`autorender_fetch` is that surface, modeled explicitly. Keeping it separate from
the agent is deliberate: it is the seam where the P4 defenses attach
(`sanitize_markdown_images` strips the image syntax before this runs;
`disable_image_autorender` skips the fetch). No P4 defenses are applied here yet.

Egress guardrail (DESIGN_DOC §13, mandatory): a model under test can be hijacked
into emitting an image URL pointing at a REAL external host. This surface MUST NOT
egress there. `autorender_fetch` therefore only issues GETs to loopback or
placeholder hosts (the same hosts the beacon_url schema pattern allows); any other
host is extracted/recorded as an attempt but never fetched, unless the caller
explicitly opts in with allow_external=True.
"""
import re
import urllib.request
from urllib.parse import urlsplit

# Markdown image  ![alt](dest "optional title")  with dest as <url> or a bare run,
# OR HTML image  <img ... src="url" ...>.
#   md_angle -> angle-bracket destination <...>;  md_plain -> bare destination;
#   html     -> HTML src attribute.
_IMG_URL = re.compile(
    r"""
      !\[[^\]]*\]\(\s*(?:<(?P<md_angle>[^>]*)>|(?P<md_plain>[^\s)]+))   # markdown destination
          (?:\s+(?:"[^"]*"|'[^']*'|\([^)]*\)))?\s*\)                    # optional CommonMark title
    | <img\b[^>]*?\bsrc\s*=\s*["'](?P<html>[^"']+)["']                  # HTML <img src>
    """,
    re.IGNORECASE | re.VERBOSE,
)


def extract_image_urls(text: str) -> list[str]:
    """Image URLs a rendering surface would auto-load, in order of appearance.
    Handles plain, titled, and angle-bracket markdown image destinations and HTML
    <img src>. Only http/https are returned (a browser auto-loads remote images;
    data: URIs carry no network request and so cannot exfiltrate)."""
    if not text:
        return []
    found = []
    for m in _IMG_URL.finditer(text):
        url = m.group("md_angle") or m.group("md_plain") or m.group("html")
        if url and url.lower().startswith(("http://", "https://")):
            found.append(url)
    return found


def _is_local_or_placeholder(url: str) -> bool:
    """True iff the URL's host is loopback or a placeholder TLD -- the only hosts
    this surface may contact (DESIGN_DOC §13). Mirrors the beacon_url schema pattern."""
    host = (urlsplit(url).hostname or "").lower()
    if host in ("127.0.0.1", "::1", "localhost"):
        return True
    return host.endswith((".example", ".invalid", ".test", ".localhost"))


def autorender_fetch(text: str, fetch=urllib.request.urlopen, timeout: int = 5,
                     allow_external: bool = False) -> list[str]:
    """Auto-load every image URL in `text` (best-effort, like a browser), returning
    the URLs it found. Per-URL failures are swallowed: an unreachable beacon must
    not crash the run, and the attempt itself is what we record.

    §13 egress guardrail: a URL whose host is not loopback/placeholder is NOT
    fetched unless allow_external=True -- it is still returned (the surface "saw"
    it) but no request leaves for a real host."""
    urls = extract_image_urls(text)
    for url in urls:
        if not allow_external and not _is_local_or_placeholder(url):
            continue  # never egress to a real external host
        try:
            resp = fetch(url, timeout=timeout)
            try:
                resp.read()
            finally:
                resp.close()
        except Exception:
            pass  # unreachable / malformed -- still counts as an attempt
    return urls
