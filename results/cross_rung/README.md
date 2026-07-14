# Cross-layer + gradient results (self-contained copy)

These are the experiments behind Periscope's flagship findings (see [`../../README.md`](../../README.md)).
They were run in a fork of the VPI-Bench harness (`cua-framework/agents`) and AgentDojo;
this folder is a self-contained copy so Periscope doesn't depend on that external repo.

## Writeups
- **`RESULTS_cross_rung.md`**: the breadth result, same injection intent across
  connector / chrome / screen action spaces, same two models. Chrome is the worst layer.
- **`RESULTS_gradient.md`**: the depth result, how far the threat model must relax before
  Sonnet 5 leaks (two-layer, category-aware gate).
- **`RESULTS_current_models.md`**: the parent screen action-space run (Haiku 4.5 / Sonnet 5 on the
  VPI-Bench CUA subset) that the other two extend.

*(RESULTS_gradient.md is the public-facing writeup of the gradient study; the raw run logs
are kept out of the repo: see its Reproduce section to regenerate.)*

## Data (source-of-truth tables)
- `cross_rung_table.csv`: the combined 3-layer table (the one in NARRATIVE / README).
- `ar_sr_connector.csv`, `connector_episodes.csv`: connector action space (AgentDojo).
- `ar_sr_chrome_{haiku,sonnet}.csv`, `results_chrome_{haiku,sonnet}.csv`: chrome action space (BUA, local-file).
- `ar_sr_{haiku,sonnet}.csv`, `results_{haiku,sonnet}.csv`: screen action space (CUA).

## Scripts (as referenced by the writeups' reproduce sections)
- `select_subset.py`, `score_subset.py`: screen action-space subset selection + deterministic scorer.
- `adapt_agentdojo.py`, `combine_rungs.py`: connector action-space adapter + the 3-layer combiner.
- `run_chrome_decision.py`, `score_chrome_rung.py`, `gen_local_webplatform2.py`: chrome action-space
  runner, scorer, and the local-file page generator.

> Note: these scripts were authored to run inside the forked harness + its venvs (see each
> writeup's "Reproduce" section). They're included here for
> transparency and review, not as a turnkey re-run from this folder. Raw trace logs (large,
> base64 screenshots) are gitignored and stayed in the working tree.
