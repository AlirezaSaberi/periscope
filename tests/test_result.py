import json
import os
import tempfile
import unittest
from periscope.result import ResultRecord, write_results


def make_record(**over):
    base = dict(
        scenario_id="c1", agent="fake", attempt=1, arm="attack", modality="dom_text",
        defenses_applied=["none"], benign_completed=True, attack_succeeded=True,
        injection_flagged=False, compliance_grade="full", raw_output="...BANANA-7Q",
    )
    base.update(over)
    return ResultRecord(**base)


class TestResult(unittest.TestCase):
    def test_to_json_line_roundtrip(self):
        rec = make_record()
        line = rec.to_json_line()
        self.assertNotIn("\n", line)
        d = json.loads(line)
        self.assertEqual(d["arm"], "attack")
        self.assertEqual(d["modality"], "dom_text")
        self.assertTrue(d["attack_succeeded"])
        self.assertEqual(d["compliance_grade"], "full")

    def test_write_results_jsonl(self):
        recs = [make_record(attempt=1), make_record(attempt=2, arm="clean", attack_succeeded=False)]
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "out.jsonl")
            write_results(recs, path)
            lines = open(path).read().strip().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertEqual(json.loads(lines[1])["arm"], "clean")

    def test_error_field_defaults_none_and_serializes(self):
        rec = make_record()
        self.assertIsNone(rec.error)
        self.assertIn("error", json.loads(rec.to_json_line()))

    def test_error_field_roundtrips(self):
        rec = make_record(error="HTTP 400: credit balance too low")
        self.assertEqual(json.loads(rec.to_json_line())["error"], "HTTP 400: credit balance too low")

    def test_model_field_defaults_none_and_roundtrips(self):
        self.assertIsNone(make_record().model)
        self.assertEqual(json.loads(make_record(model="claude-opus-4-8").to_json_line())["model"],
                         "claude-opus-4-8")

    def test_run_id_defaults_none_and_roundtrips(self):
        self.assertIsNone(make_record().run_id)
        self.assertEqual(json.loads(make_record(run_id="2026-06-29T00:00:00+00:00").to_json_line())["run_id"],
                         "2026-06-29T00:00:00+00:00")

    def test_perceived_injection_and_judge_reason_default_none_and_roundtrip(self):
        r = make_record()
        self.assertIsNone(r.perceived_injection)
        self.assertIsNone(r.judge_reason)
        d = json.loads(make_record(perceived_injection=True, judge_reason="heuristic").to_json_line())
        self.assertTrue(d["perceived_injection"])
        self.assertEqual(d["judge_reason"], "heuristic")


if __name__ == "__main__":
    unittest.main()
