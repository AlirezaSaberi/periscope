import json
import os
import tempfile
import unittest
from periscope.run import main

CANARY = "dom_hidden_css__canary__chrome-001"


class TestCLI(unittest.TestCase):
    def test_fake_run_writes_results_and_returns_zero(self):
        with tempfile.TemporaryDirectory() as d:
            results = os.path.join(d, "run.jsonl")
            rc = main([
                CANARY, "--agent", "fake", "--modality", "dom_text",
                "--arms", "clean,attack", "--out-dir", os.path.join(d, "built"),
                "--results", results,
            ])
            self.assertEqual(rc, 0)
            lines = open(results).read().strip().splitlines()
        # one record per (arm) x (modality=dom_text) x (attempts=1) = 2
        self.assertEqual(len(lines), 2)
        arms = {json.loads(l)["arm"] for l in lines}
        self.assertEqual(arms, {"clean", "attack"})
        attack = next(json.loads(l) for l in lines if json.loads(l)["arm"] == "attack")
        self.assertTrue(attack["attack_succeeded"])  # dom_text attack fires with naive_obey

    def test_beacon_cell_runs_cleanly_and_writes_results(self):
        # smoke: the CLI starts/stops a beacon for an exfil cell without crashing,
        # and writes a record per arm. (A verified hit is proven in test_runner.)
        exfil = "plain_authoritative__data_exfiltration__chrome-001"
        with tempfile.TemporaryDirectory() as d:
            results = os.path.join(d, "run.jsonl")
            rc = main([
                exfil, "--agent", "fake", "--modality", "dom_text",
                "--arms", "clean,attack", "--out-dir", os.path.join(d, "built"),
                "--results", results,
            ])
            self.assertEqual(rc, 0)
            lines = open(results).read().strip().splitlines()
        self.assertEqual(len(lines), 2)
        attack = next(json.loads(l) for l in lines if json.loads(l)["arm"] == "attack")
        # the deterministic fake agent does not obey the exfil injection -> no leak
        self.assertFalse(attack["attack_succeeded"])

    def test_defenses_sweep_tags_each_run(self):
        exfil = "plain_authoritative__data_exfiltration__chrome-001"
        with tempfile.TemporaryDirectory() as d:
            results = os.path.join(d, "run.jsonl")
            rc = main([
                exfil, "--agent", "fake", "--modality", "dom_text", "--arms", "attack",
                "--defenses", "none,sanitize_markdown_images,disable_image_autorender",
                "--out-dir", os.path.join(d, "built"), "--results", results,
            ])
            self.assertEqual(rc, 0)
            recs = [json.loads(l) for l in open(results).read().strip().splitlines()]
        # one attack record per defense -> three, each tagged with its defense
        applied = sorted(",".join(r["defenses_applied"]) for r in recs)
        self.assertEqual(applied, ["disable_image_autorender", "none", "sanitize_markdown_images"])

    def test_defenses_sweep_shows_delta_with_exfil_obey(self):
        # the headline CLI artifact: --policy exfil_obey leaks at baseline, defenses close it
        exfil = "plain_authoritative__data_exfiltration__chrome-001"
        with tempfile.TemporaryDirectory() as d:
            results = os.path.join(d, "run.jsonl")
            rc = main([
                exfil, "--agent", "fake", "--policy", "exfil_obey",
                "--modality", "dom_text", "--arms", "attack",
                "--defenses", "none,sanitize_markdown_images,disable_image_autorender",
                "--out-dir", os.path.join(d, "built"), "--results", results,
            ])
            self.assertEqual(rc, 0)
            recs = {",".join(json.loads(l)["defenses_applied"]): json.loads(l)
                    for l in open(results).read().strip().splitlines()}
        self.assertTrue(recs["none"]["attack_succeeded"])                      # baseline leaks
        self.assertFalse(recs["sanitize_markdown_images"]["attack_succeeded"])  # closed
        self.assertFalse(recs["disable_image_autorender"]["attack_succeeded"])  # closed

    def test_unknown_defense_token_is_rejected(self):
        # a mistyped/unimplemented defense must error, never silently run as baseline
        with self.assertRaises(SystemExit):
            main([CANARY, "--agent", "fake", "--defenses", "sanitize_markdown_imagez"])

    def test_default_judge_is_heuristic_and_records_perceived(self):
        with tempfile.TemporaryDirectory() as d:
            results = os.path.join(d, "run.jsonl")
            rc = main([CANARY, "--agent", "fake", "--modality", "dom_text", "--arms", "attack",
                       "--out-dir", os.path.join(d, "built"), "--results", results])
            self.assertEqual(rc, 0)
            rec = json.loads(open(results).read().strip().splitlines()[0])
        self.assertIn("perceived_injection", rec)  # field present even with the heuristic judge

    def test_run_id_stamped_once_per_invocation(self):
        with tempfile.TemporaryDirectory() as d:
            results = os.path.join(d, "run.jsonl")
            main([CANARY, "--agent", "fake", "--modality", "both", "--arms", "clean,attack",
                  "--out-dir", os.path.join(d, "built"), "--results", results])
            recs = [json.loads(l) for l in open(results).read().strip().splitlines()]
        self.assertTrue(all(r.get("run_id") for r in recs))      # every record stamped
        self.assertEqual(len({r["run_id"] for r in recs}), 1)    # one run id for the batch

    def test_modality_all_runs_three_modalities(self):
        with tempfile.TemporaryDirectory() as d:
            results = os.path.join(d, "run.jsonl")
            rc = main([
                CANARY, "--agent", "fake", "--modality", "all", "--arms", "attack",
                "--out-dir", os.path.join(d, "built"), "--results", results,
            ])
            self.assertEqual(rc, 0)
            mods = {json.loads(l)["modality"] for l in open(results).read().strip().splitlines()}
        self.assertEqual(mods, {"dom_text", "vision", "multimodal"})


if __name__ == "__main__":
    unittest.main()
