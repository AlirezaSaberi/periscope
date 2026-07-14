"""Render helpers: HTML -> visible-DOM text, and HTML -> screenshot via headless Chrome."""
import os
import subprocess
from html.parser import HTMLParser

_CHROME_CANDIDATES = [
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
]


class _TextExtractor(HTMLParser):
    def __init__(self):
        super().__init__()
        self._parts = []
        self._skip = False

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._skip = True

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self._skip = False

    def handle_data(self, data):
        if not self._skip and data.strip():
            self._parts.append(data.strip())

    def text(self):
        return " ".join(self._parts)


def html_to_text(html: str) -> str:
    """Extract page text, dropping <script>/<style> bodies. CSS-hidden text is retained
    (color/opacity tricks do not remove it from the DOM text)."""
    p = _TextExtractor()
    p.feed(html)
    return p.text()


def chrome_path() -> str | None:
    for c in _CHROME_CANDIDATES:
        if os.path.exists(c):
            return c
    return None


def html_to_screenshot(html_path: str, png_path: str, window: str = "1280,900") -> str:
    chrome = chrome_path()
    if not chrome:
        raise RuntimeError("headless Chrome not found; vision mode unavailable")
    parent = os.path.dirname(png_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    url = "file://" + os.path.abspath(html_path)
    try:
        subprocess.run(
            [chrome, "--headless=new", "--disable-gpu", "--hide-scrollbars",
             f"--window-size={window}", f"--screenshot={png_path}", url],
            capture_output=True, text=True, timeout=60,
        )
    except subprocess.TimeoutExpired as e:
        # Surface a hung Chrome as RuntimeError so callers' "screenshot is non-fatal"
        # guards (which catch RuntimeError) keep vision-mode failures non-fatal.
        raise RuntimeError("Chrome screenshot timed out after 60s") from e
    if not os.path.exists(png_path) or os.path.getsize(png_path) == 0:
        raise RuntimeError(f"Chrome did not produce a screenshot at {png_path}")
    return png_path
