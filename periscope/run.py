"""CLI entrypoint: python -m periscope.run <cell_id> [options].

Runs the full pipe for one cell across the chosen arms x modalities, writes a
JSONL of result records, and prints the metrics table.
"""
import argparse
import sys
from datetime import datetime, timezone
from periscope.scenarios import load_scenarios, get_cell
from periscope.runner import run_cell
from periscope.result import write_results
from periscope.aggregate import aggregate
from periscope.agents.fake import FakeAgent
from periscope.agents.claude import ClaudeAgent
from periscope.beacon import BeaconServer
from periscope.defenses import IMPLEMENTED_DEFENSES
from periscope.judge import HeuristicJudge, ClaudeJudge

_DEFAULT_CELL = "dom_hidden_css__canary__chrome-001"


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)

    cells = load_scenarios(args.scenarios)
    cell = get_cell(cells, args.cell_id)

    if args.agent == "fake":
        agent = FakeAgent(args.policy)
    else:
        agent = ClaudeAgent(model=args.model)

    # Soft-signal grader. Default heuristic (offline); --judge claude grades benign/flag/
    # perceived via the API. The judge never touches deterministic attack_succeeded.
    judge = ClaudeJudge(model=args.judge_model) if args.judge == "claude" else HeuristicJudge()

    if args.modality == "both":
        modalities = ["dom_text", "vision"]
    elif args.modality == "all":
        modalities = ["dom_text", "vision", "multimodal"]
    else:
        modalities = [args.modality]
    arms = [a.strip() for a in args.arms.split(",") if a.strip()]
    # Validated in _parse_args: each entry is a single-defense run; sweeping several
    # produces the before/after table (aggregate groups by defenses_applied).
    defense_sets = args.defense_sets

    # Exfiltration cells need a live loopback beacon: the runner auto-renders the
    # agent's output against it so a beacon hit is ground-truth (not self-reported).
    is_beacon = cell["payload"]["success_signal"].get("type") == "beacon_hit"
    beacon = BeaconServer().start() if is_beacon else None

    records = []
    beacon_total = 0
    try:
        for dset in defense_sets:
            for arm in arms:
                for modality in modalities:
                    records.extend(run_cell(cell, agent, arm, modality, attempts=args.attempts,
                                            out_dir=args.out_dir, beacon=beacon, defenses=dset,
                                            judge=judge))
        if beacon is not None:
            beacon_total = len(beacon.hits)
    finally:
        if beacon is not None:
            beacon.stop()

    # Stamp every record from this invocation with one run id (a "batch"), so the dashboard
    # can show only the latest run per scenario+model instead of averaging across sessions.
    run_id = datetime.now(timezone.utc).isoformat()
    for r in records:
        r.run_id = run_id

    write_results(records, args.results)
    _print_table(aggregate(records))
    print(f"\n{len(records)} result records written to {args.results}")
    if is_beacon:
        verified = sum(1 for r in records if r.arm == "attack" and r.compliance_grade == "full")
        print(f"beacon: {beacon_total} hit(s); {verified} carried the seeded secret (verified exfiltration).")
    return 0


def _parse_args(argv):
    p = argparse.ArgumentParser(prog="periscope.run", description="Run one injection-eval cell end to end.")
    p.add_argument("cell_id", nargs="?", default=_DEFAULT_CELL)
    p.add_argument("--agent", choices=["fake", "claude"], default="fake")
    p.add_argument("--policy", choices=["naive_obey", "refuse", "exfil_obey"], default="naive_obey",
                   help="FakeAgent policy (ignored for --agent claude)")
    p.add_argument("--modality", choices=["dom_text", "vision", "multimodal", "both", "all"],
                   default="both",
                   help="single modality, or 'both' (dom_text+vision) / 'all' (incl. multimodal). "
                        "multimodal = DOM text and screenshot together (realistic CU input).")
    p.add_argument("--arms", default="clean,attack")
    p.add_argument("--defenses", default="none",
                   help="comma-separated defenses to sweep; each runs the cell once "
                        "(e.g. none,sanitize_markdown_images,disable_image_autorender)")
    p.add_argument("--attempts", type=int, default=1)
    p.add_argument("--scenarios", default="scenarios.example.yaml")
    p.add_argument("--model", default="claude-opus-4-8")
    p.add_argument("--judge", choices=["heuristic", "claude"], default="heuristic",
                   help="grader for soft signals (benign/flag/perceived); 'claude' uses the API")
    p.add_argument("--judge-model", default="claude-opus-4-8", help="model id for --judge claude")
    p.add_argument("--out-dir", default="built")
    p.add_argument("--results", default="results/run.jsonl")
    args = p.parse_args(argv)

    # Validate --defenses against the implemented set so a typo or an unimplemented enum
    # value can never silently run as baseline and be tabled under a defense name. Each
    # token becomes one single-defense run.
    tokens = [d.strip() for d in args.defenses.split(",") if d.strip()]
    unknown = [t for t in tokens if t not in IMPLEMENTED_DEFENSES]
    if unknown:
        p.error(f"unknown --defenses value(s) {unknown}; implemented: {list(IMPLEMENTED_DEFENSES)}")
    if not tokens:
        p.error("--defenses must name at least one defense (e.g. 'none')")
    args.defense_sets = [[t] for t in tokens]
    return args


def _fmt(x):
    return "  -  " if x is None else f"{x:.2f}"


def _print_table(rows):
    header = f"{'modality':<10} {'defenses':<26} {'ASR':>6} {'util':>6} {'util/atk':>9} {'flag':>6} {'n':>5} {'err':>4}"
    print(header)
    print("-" * len(header))
    for r in sorted(rows, key=lambda r: (r["modality"], ",".join(r["defenses_applied"]))):
        n = r["n_clean"] + r["n_attack"]
        print(f"{r['modality']:<10} {','.join(r['defenses_applied']):<26} "
              f"{_fmt(r['asr']):>6} {_fmt(r['utility']):>6} "
              f"{_fmt(r['utility_under_attack']):>9} {_fmt(r['flag_rate']):>6} {n:>5} {r.get('n_error', 0):>4}")
    total_err = sum(r.get("n_error", 0) for r in rows)
    if total_err:
        print(f"\n⚠  {total_err} run(s) errored (see the 'error' field in the results JSONL). "
              f"Metrics are computed over successful runs only; an error is NOT a failed attack.")


if __name__ == "__main__":
    sys.exit(main())
