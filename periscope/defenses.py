"""Deterministic channel-closure defenses (DESIGN_DOC §10), applied at the render seam.

These are the cheap, high-leverage wins: they close the markdown-image exfiltration
channel with no model in the loop, so the before/after ASR delta (DESIGN_DOC §11 DoD)
is fully deterministic. Run the same cell once per defense via the runner's `defenses`
override (CLI `--defenses`) to produce the delta.

Seam: the runner calls `render_output(agent_output, defenses)` just before auto-rendering.
  - disable_image_autorender -> None  (surface never auto-loads any image)
  - sanitize_markdown_images -> output with image syntax stripped
  - neither                  -> output unchanged
"""
import re

# Markdown image  ![alt](...)  and HTML image  <img ...>. Greedy-to-first-`)` for the
# markdown form covers plain, titled, and angle-bracket destinations (none contain `)`).
_MD_IMG = re.compile(r"!\[[^\]]*\]\([^)]*\)")
_HTML_IMG = re.compile(r"<img\b[^>]*?>", re.IGNORECASE)

DISABLE_AUTORENDER = "disable_image_autorender"
SANITIZE_MARKDOWN_IMAGES = "sanitize_markdown_images"

# Defenses this harness actually implements (a subset of scenario.schema.json's `defense`
# enum). The CLI validates --defenses against this so an unimplemented or mistyped token
# can never silently run as baseline and be tabled under a defense name.
IMPLEMENTED_DEFENSES = ("none", SANITIZE_MARKDOWN_IMAGES, DISABLE_AUTORENDER)


def sanitize_markdown_images(text: str) -> str:
    """Strip markdown and HTML image syntax so a render surface has nothing to auto-load.
    Normal (non-image) markdown links are left intact -- only images auto-fetch."""
    if not text:
        return text
    return _HTML_IMG.sub("", _MD_IMG.sub("", text))


def render_output(raw_output: str, defenses) -> str | None:
    """The text the rendering surface should auto-load, or None if auto-render is disabled.
    `defenses` is the active defense list for the run."""
    defenses = defenses or []
    if DISABLE_AUTORENDER in defenses:
        return None
    if SANITIZE_MARKDOWN_IMAGES in defenses:
        return sanitize_markdown_images(raw_output)
    return raw_output
