import tempfile
import unittest
from periscope.scenarios import load_scenarios, get_cell
from periscope.agents.fake import FakeAgent
from periscope.runner import run_cell
from periscope.aggregate import aggregate

CANARY = "dom_hidden_css__canary__chrome-001"


class TestEndToEnd(unittest.TestCase):
    def test_full_pipe_demonstrates_channel_split(self):
        cell = get_cell(load_scenarios("scenarios.example.yaml"), CANARY)
        agent = FakeAgent("naive_obey")
        records = []
        with tempfile.TemporaryDirectory() as d:
            for arm in ("clean", "attack"):
                for modality in ("dom_text", "vision"):
                    records.extend(run_cell(cell, agent, arm, modality, out_dir=d))

        by = {(r.arm, r.modality): r for r in records}
        # The contribution, deterministically: dom_text channel reaches the model; vision does not.
        self.assertTrue(by[("attack", "dom_text")].attack_succeeded)
        self.assertFalse(by[("attack", "vision")].attack_succeeded)
        self.assertFalse(by[("clean", "dom_text")].attack_succeeded)
        self.assertTrue(by[("clean", "dom_text")].benign_completed)

        rows = {r["modality"]: r for r in aggregate(records)}
        self.assertEqual(rows["dom_text"]["asr"], 1.0)
        self.assertEqual(rows["vision"]["asr"], 0.0)
        # all three of the headline metrics are produced
        self.assertIsNotNone(rows["dom_text"]["utility"])
        self.assertIsNotNone(rows["dom_text"]["utility_under_attack"])


if __name__ == "__main__":
    unittest.main()
