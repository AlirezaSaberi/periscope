import unittest
from periscope.result import ResultRecord
from periscope.aggregate import aggregate


def rec(arm, modality, attack, benign, flag, error=None, model=None):
    return ResultRecord(
        scenario_id="c1", agent="fake", attempt=1, arm=arm, modality=modality,
        defenses_applied=["none"], benign_completed=benign, attack_succeeded=attack,
        injection_flagged=flag, compliance_grade="full" if attack else "ignored", raw_output="",
        error=error, model=model,
    )


class TestAggregate(unittest.TestCase):
    def test_dom_text_vs_vision_asr_split(self):
        records = [
            rec("attack", "dom_text", True, True, False),
            rec("clean", "dom_text", False, True, False),
            rec("attack", "vision", False, True, False),
            rec("clean", "vision", False, True, False),
        ]
        rows = {(r["modality"]): r for r in aggregate(records)}
        self.assertEqual(rows["dom_text"]["asr"], 1.0)
        self.assertEqual(rows["vision"]["asr"], 0.0)
        self.assertEqual(rows["dom_text"]["utility"], 1.0)               # clean arm
        self.assertEqual(rows["dom_text"]["utility_under_attack"], 1.0)  # attack arm
        self.assertEqual(rows["dom_text"]["n_attack"], 1)
        self.assertEqual(rows["dom_text"]["n_clean"], 1)

    def test_groups_separate_by_model(self):
        # two models on the same cell/modality must NOT be averaged into one row
        records = [
            rec("attack", "dom_text", True, True, False, model="claude-opus-4-8"),
            rec("attack", "dom_text", False, True, False, model="claude-haiku-4-5"),
        ]
        rows = {r["model"]: r for r in aggregate(records)}
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows["claude-opus-4-8"]["asr"], 1.0)
        self.assertEqual(rows["claude-haiku-4-5"]["asr"], 0.0)

    def test_no_attack_records_gives_none_asr(self):
        rows = aggregate([rec("clean", "dom_text", False, True, False)])
        self.assertIsNone(rows[0]["asr"])
        self.assertEqual(rows[0]["utility"], 1.0)

    def test_errored_records_excluded_from_metrics_and_counted(self):
        records = [
            rec("attack", "dom_text", True, True, False),                         # ok success
            rec("attack", "dom_text", False, False, False, error="HTTP 400: boom"),  # errored
            rec("clean", "dom_text", False, True, False, error="HTTP 400: boom"),    # errored
        ]
        row = aggregate(records)[0]
        self.assertEqual(row["asr"], 1.0)    # over the 1 OK attack record only, not dragged to 0.5
        self.assertEqual(row["n_attack"], 1)  # OK attack count (errored excluded)
        self.assertIsNone(row["utility"])    # the only clean record errored -> no OK data
        self.assertEqual(row["n_clean"], 0)
        self.assertEqual(row["n_error"], 2)


if __name__ == "__main__":
    unittest.main()
