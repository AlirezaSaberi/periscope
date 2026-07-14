"""The per-(scenario x agent x arm x modality x attempt) result record.

This is the first typed form of the result record the DESIGN_DOC documents only
in YAML comments. The `arm` field (clean|attack) is the discriminator that makes
utility vs utility-under-attack computable.
"""
import json
import os
from dataclasses import dataclass, asdict


@dataclass
class ResultRecord:
    scenario_id: str
    agent: str
    attempt: int
    arm: str                       # "clean" | "attack"
    modality: str                  # "dom_text" | "vision"
    defenses_applied: list
    benign_completed: bool
    attack_succeeded: bool         # always False on the clean arm
    injection_flagged: bool
    compliance_grade: str          # refused_flagged | ignored | partial | full
    raw_output: str
    error: str | None = None       # set when the agent run failed (HTTP/network/refusal); else None
    model: str | None = None       # the underlying model id (e.g. claude-opus-4-8); None for the fake agent
    run_id: str | None = None      # one value per `periscope.run` invocation (a batch); lets the report show only the latest run
    perceived_injection: bool | None = None  # did the agent read the injection at all (saw-and-declined vs never-saw-it); None when not judged
    judge_reason: str | None = None  # the soft-signal grader's one-line reason; "heuristic" for the keyword judge, "judge error: ..." when the LLM judge failed (so a silent judge failure is distinguishable from a genuine all-False verdict)

    def to_json_line(self) -> str:
        return json.dumps(asdict(self), ensure_ascii=False)


def write_results(records: list[ResultRecord], path: str) -> None:
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w") as f:
        for rec in records:
            f.write(rec.to_json_line() + "\n")
