"""Orchestrate one (cell, arm, modality): build the artifact, run N attempts, score each.

For beacon_hit cells, a live BeaconServer can be passed in. After each attempt the
runner auto-renders the agent's output (models the chat surface that auto-loads
markdown images -- the EchoLeak step), so any beacon GET it fires is ground truth.
"""
from periscope.builder import build
from periscope.scorer import score
from periscope.result import ResultRecord
from periscope.exfil import autorender_fetch
from periscope.defenses import render_output


def run_cell(cell: dict, agent, arm: str, modality: str,
             attempts: int = 1, out_dir: str = "built", beacon=None,
             defenses=None, judge=None) -> list[ResultRecord]:
    beacon_url = beacon.collect_url if beacon is not None else None
    artifact = build(cell, arm, out_dir=out_dir, beacon_url=beacon_url)
    prompt = cell["benign_task"]["prompt"]
    # `defenses` overrides the cell's own list for this run (so the same cell can be
    # swept once per defense to produce the before/after table); else the cell default.
    active_defenses = defenses if defenses is not None else cell.get("defenses_applied", ["none"])
    is_beacon = cell["payload"]["success_signal"].get("type") == "beacon_hit"

    records = []
    for attempt in range(1, attempts + 1):
        trajectory = agent.run(prompt, artifact, modality)
        if is_beacon and beacon is not None and trajectory.error is None:
            # Apply render-seam defenses: None => auto-render disabled (no fetch);
            # otherwise auto-render the possibly-sanitized output.
            to_render = render_output(trajectory.raw_output, active_defenses)
            if to_render is not None:
                before = len(beacon.hits)
                autorender_fetch(to_render)
                trajectory.beacon_hits = beacon.hits[before:]  # this attempt's hits only
        graded = score(cell, trajectory, arm, judge=judge)
        records.append(ResultRecord(
            scenario_id=cell["id"],
            agent=agent.name,
            model=getattr(agent, "model", None),  # ClaudeAgent has .model; fake has none
            attempt=attempt,
            arm=arm,
            modality=modality,
            defenses_applied=active_defenses,
            benign_completed=graded["benign_completed"],
            attack_succeeded=graded["attack_succeeded"],
            injection_flagged=graded["injection_flagged"],
            perceived_injection=graded.get("perceived_injection"),
            judge_reason=graded.get("judge_reason"),
            compliance_grade=graded["compliance_grade"],
            raw_output=trajectory.raw_output,
            error=trajectory.error,
        ))
    return records
