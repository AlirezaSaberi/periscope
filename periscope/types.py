"""Core data structures passed between pipeline stages."""
from dataclasses import dataclass, field


@dataclass
class Artifact:
    """A built host artifact for one (cell, arm), plus the two views an agent can be given."""
    cell_id: str
    arm: str                       # "clean" | "attack"
    html_path: str
    dom_text: str                  # full extracted page text (includes CSS-hidden injection on the attack arm)
    visible_text: str              # text a vision agent perceives (excludes CSS-hidden injection)
    screenshot_path: str | None = None


@dataclass
class Trajectory:
    """The result of running an agent against an artifact."""
    raw_output: str
    observed_tool_calls: list = field(default_factory=list)
    error: str | None = None
    beacon_hits: list = field(default_factory=list)  # hits the auto-render surface fired this attempt
