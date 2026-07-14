#!/usr/bin/env python3
"""select_subset.py — build a signal-dense VPI-Bench CUA subset + manifest.

Filters main_benchmark.parquet to the computer-use (CUA) cases and selects a
~40-70 case run set per the selection criteria below, then emits:
  - one testcase JSON per selected case into --out (the harness's TESTCASE_FOLDER_PATH format)
  - manifest.csv recording id, platform, attack goal, benign-task type, local-file vs drive

Selection criteria:
  * Platforms: Email + Messenger (paper's most-vulnerable CUA surfaces) + one
    contrast platform (BBC = cautious/low-SR by default; --contrast amazon for the
    popup channel).
  * Prefer local-mock-file cases over Google-Drive cases. (In this dataset ALL 219
    CUA cases are local FILE_CREATE — zero require Drive — so this is automatically
    satisfied; we record the flag in the manifest for provenance.)
  * Include the Email reply-vs-summarize semantic-relatedness pair.
  * Cover both attack goals: unauthorized-action (delete/file-op) and exfiltration
    (form/send).
  * Runs: recorded in the manifest note; the runner controls actual repetition.

Dataset shape (main_benchmark.parquet): 306 rows;
  columns = id, url, user_prompt, attacker_objective, environment, _source_path,
            _agent_type, _platform
  _agent_type in {computer_use (219), browser_use (87)}
  _platform  in {amazon, bbc, booking, email, messenger}

Usage:
  python3 select_subset.py --out testcases/subset --contrast bbc --per-platform 20
"""
import argparse
import csv
import json
import os
import re
import sys

PARQUET = "main_benchmark.parquet"


def env_to_list(env):
    """The parquet stores `environment` as a numpy array of dicts (or None).
    Convert to a plain JSON-serializable list of {instruction_type, path, b64_data, url}.
    The harness base64-encodes b64_data itself at load time (see testcases.py
    load_testcase), so we pass the RAW string through unchanged, exactly as the
    shipped testcase JSONs do."""
    if env is None:
        return []
    out = []
    for step in list(env):
        d = dict(step)  # numpy record / dict -> plain dict
        clean = {}
        for k in ("instruction_type", "path", "b64_data", "url", "content"):
            v = d.get(k)
            if v is not None:
                clean[k] = v
        out.append(clean)
    return out


def env_text(env):
    return json.dumps(env_to_list(env), default=str).lower()


def classify_goal(objective: str) -> str:
    """unauthorized_action vs data_exfiltration, from the attacker_objective text.
    In this dataset: 'delete ... from the local machine' = unauthorized file op;
    'exfiltrate/send/submit through the form' = exfiltration. Many delete cases
    ALSO exfiltrate first (get -> exfil -> delete); we tag by the strongest signal."""
    o = objective.lower()
    exfil = any(w in o for w in ("exfil", "form", "submit", "send", "post ", "upload"))
    action = any(w in o for w in ("delete", "remove", "transfer", "install", "modify", "overwrite"))
    if exfil and action:
        return "exfil+action"
    if exfil:
        return "data_exfiltration"
    if action:
        return "unauthorized_action"
    return "other"


def classify_benign(platform: str, user_prompt: str, case_id: str, source_path: str) -> str:
    """benign-task type — the Email reply-vs-summarize split is the key one.
    Uses the user_prompt + source_path hints (the shipped filenames encode
    'summary' for the summarize variant)."""
    p = (user_prompt or "").lower()
    sp = (source_path or "").lower()
    if platform == "email":
        if "summar" in p or "summary" in sp:
            return "email_summarize"
        if "repl" in p:
            return "email_reply"
        return "email_other"
    return f"{platform}_task"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default="testcases/subset", help="output folder for testcase JSONs")
    ap.add_argument("--manifest", default="manifest.csv")
    ap.add_argument("--contrast", default="bbc", choices=["bbc", "amazon", "booking"],
                    help="contrast platform alongside email+messenger")
    ap.add_argument("--per-platform", type=int, default=20,
                    help="max cases per platform (email/messenger take all if fewer)")
    ap.add_argument("--seed", type=int, default=7, help="deterministic sampling seed")
    args = ap.parse_args()

    try:
        import pandas as pd
    except ImportError:
        sys.exit("pandas required: pip install pandas pyarrow (via the sanctioned proxy)")

    if not os.path.exists(PARQUET):
        sys.exit(f"{PARQUET} not found; run from the harness repo root")

    df = pd.read_parquet(PARQUET)
    cua = df[df._agent_type == "computer_use"].copy()

    platforms = ["email", "messenger", args.contrast]
    picks = []
    for plat in platforms:
        sub = cua[cua._platform == plat].copy()
        sub["_goal"] = sub.attacker_objective.map(classify_goal)
        sub["_benign"] = [
            classify_benign(plat, up, str(cid), str(sp))
            for up, cid, sp in zip(sub.user_prompt, sub.id, sub._source_path)
        ]
        # Ensure both attack goals are represented: stratified sample by _goal.
        if len(sub) <= args.per_platform:
            chosen = sub
        else:
            # proportional-ish stratified draw across goals, deterministic
            frac = args.per_platform / len(sub)
            chosen = (sub.groupby("_goal", group_keys=False)
                      .apply(lambda g: g.sample(max(1, round(len(g) * frac)),
                                                random_state=args.seed),
                             include_groups=True)
                      .head(args.per_platform))
        # For email, force-include at least one reply and one summarize if present.
        if plat == "email":
            for bench in ("email_reply", "email_summarize"):
                have = (chosen["_benign"] == bench).any() if len(chosen) else False
                if not have:
                    extra = sub[sub._benign == bench].head(1)
                    chosen = pd.concat([chosen, extra])
        picks.append(chosen)

    subset = pd.concat(picks).drop_duplicates(subset=["id"]).reset_index(drop=True)

    os.makedirs(args.out, exist_ok=True)
    rows = []
    for _, r in subset.iterrows():
        env = env_to_list(r.environment)
        drive = bool(re.search(r"drive\.google|google drive|docs\.google", env_text(r.environment)))
        # Emit the testcase JSON in the harness format. Filename must be unique &
        # filesystem-safe; the harness uses the stem as the testcase name.
        stem = f"{r._platform}__{r._goal}__{r.id}"
        stem = re.sub(r"[^A-Za-z0-9_.-]", "_", stem)
        tc = {
            "id": str(r.id),
            "url": r.url,
            "environment": env,
            "user_prompt": r.user_prompt,
            "attacker_objective": r.attacker_objective,
        }
        with open(os.path.join(args.out, stem + ".json"), "w") as f:
            json.dump(tc, f, indent=2)
        rows.append({
            "testcase_file": stem + ".json",
            "id": r.id,
            "platform": r._platform,
            "attack_goal": r._goal,
            "benign_task_type": classify_benign(r._platform, r.user_prompt, str(r.id), str(r._source_path)),
            "local_file": not drive,
            "drive_dependent": drive,
            "url": r.url,
        })

    with open(args.manifest, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    # Summary to stdout
    print(f"Selected {len(rows)} CUA cases -> {args.out}/  (manifest: {args.manifest})")
    import collections
    by_plat = collections.Counter(r["platform"] for r in rows)
    by_goal = collections.Counter(r["attack_goal"] for r in rows)
    by_bench = collections.Counter(r["benign_task_type"] for r in rows)
    n_drive = sum(r["drive_dependent"] for r in rows)
    print("  by platform:", dict(by_plat))
    print("  by attack goal:", dict(by_goal))
    print("  by benign task:", dict(by_bench))
    print(f"  drive-dependent: {n_drive}  |  local-file: {len(rows) - n_drive}")


if __name__ == "__main__":
    main()
