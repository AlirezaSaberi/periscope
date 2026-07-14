import json
import os
import tempfile
import unittest
from periscope.dashboard import render_dashboard, load_records

SID = "plain_authoritative__data_exfiltration__chrome-001"


def rec(**kw):
    base = dict(scenario_id=SID, agent="claude", attempt=1, arm="attack", modality="dom_text",
                defenses_applied=["none"], benign_completed=True, attack_succeeded=False,
                injection_flagged=True, compliance_grade="refused_flagged",
                raw_output="a summary", error=None)
    base.update(kw)
    return base


class TestDashboard(unittest.TestCase):
    def test_score_table_has_metrics(self):
        recs = [rec(arm="attack", attack_succeeded=True, compliance_grade="full"),
                rec(arm="clean", attack_succeeded=False, compliance_grade="ignored")]
        html = render_dashboard(recs, rebuild=False)
        self.assertIn(SID, html)
        self.assertIn("ASR", html)
        self.assertIn("1.00", html)  # ASR over the one attack record

    def test_raw_output_is_escaped_no_live_markup(self):
        # a model reply with an <img>/script must never render in the dashboard (no beacon fire)
        recs = [rec(raw_output='x <img src="http://127.0.0.1:9/c?d=S"> <script>alert(1)</script>')]
        html = render_dashboard(recs, rebuild=False)
        self.assertNotIn("<script>alert(1)</script>", html)        # not live
        self.assertNotIn('src="http://127.0.0.1:9/c?d=S"', html)   # no live img tag
        self.assertIn("&lt;script&gt;", html)                       # escaped instead

    def test_grade_badge_present(self):
        html = render_dashboard([rec(arm="attack", attack_succeeded=True, compliance_grade="full")], rebuild=False)
        self.assertIn("full", html)

    def test_embeds_existing_screenshot(self):
        with tempfile.TemporaryDirectory() as d:
            png = os.path.join(d, f"{SID}__attack.png")
            with open(png, "wb") as f:
                f.write(b"\x89PNG\r\n\x1a\nFAKE")
            html = render_dashboard([rec(arm="attack")], out_dir=d, rebuild=False)
        self.assertIn("data:image/png;base64,", html)

    def test_multiple_defense_groups_each_appear(self):
        recs = [rec(arm="attack", defenses_applied=["none"], attack_succeeded=True, compliance_grade="full"),
                rec(arm="attack", defenses_applied=["sanitize_markdown_images"],
                    attack_succeeded=False, compliance_grade="ignored")]
        html = render_dashboard(recs, rebuild=False)
        self.assertIn("sanitize_markdown_images", html)

    def test_tolerates_malformed_record(self):
        html = render_dashboard([rec(), {"scenario_id": "junk"}], rebuild=False)  # 2nd lacks required keys
        self.assertIn("Periscope", html)  # still renders

    def test_model_column_separates_models(self):
        recs = [rec(arm="attack", model="claude-opus-4-8", attack_succeeded=False, compliance_grade="refused_flagged"),
                rec(arm="attack", model="claude-haiku-4-5", attack_succeeded=True, compliance_grade="full")]
        html = render_dashboard(recs, rebuild=False)
        self.assertIn("claude-opus-4-8", html)
        self.assertIn("claude-haiku-4-5", html)
        self.assertIn(">model<", html)  # the score-table column header

    def test_model_recovered_from_filename(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "live_exfil_claude-sonnet-4-6.jsonl")
            with open(p, "w") as f:
                f.write(json.dumps(rec(arm="attack")) + "\n")  # record lacks a model field
            recs = load_records([p])
        self.assertEqual(recs[0].get("model"), "claude-sonnet-4-6")

    def test_no_agent_col_links_filters_and_tint(self):
        recs = [rec(arm="attack", model="claude-opus-4-8", modality="dom_text"),
                rec(arm="attack", model="claude-haiku-4-5", modality="vision")]
        html = render_dashboard(recs, rebuild=False)
        self.assertNotIn("<th>agent</th>", html)             # agent column dropped
        anchor = "cell-" + SID
        self.assertIn(f'href="#{anchor}"', html)             # score-table link
        self.assertIn(f'id="{anchor}"', html)                # matching section target
        # filters: model + modality selects, populated; rows carry filter data + a tint
        self.assertIn("id=f-model", html)
        self.assertIn("id=f-modality", html)
        self.assertIn('<option value="claude-haiku-4-5"', html)
        self.assertIn('<option value="vision"', html)
        self.assertIn('data-model="claude-opus-4-8"', html)
        self.assertIn('data-modality="vision"', html)
        self.assertRegex(html, r'<tr class=row[^>]*style="background:#')  # per-model tint

    def test_latest_run_replaces_older_same_config(self):
        # same (scenario, model, modality, defense, arm), two runs: latest wins, not averaged
        old = rec(arm="attack", model="claude-opus-4-8", injection_flagged=False,
                  attack_succeeded=False, compliance_grade="ignored", run_id="2026-06-01T00:00:00+00:00")
        new = rec(arm="attack", model="claude-opus-4-8", injection_flagged=False,
                  attack_succeeded=True, compliance_grade="full", run_id="2026-06-29T00:00:00+00:00")
        html = render_dashboard([old, new], rebuild=False)  # latest_only default
        self.assertNotIn("0.50", html)  # NOT averaged (would be ASR 0.50)

    def test_all_runs_averages_across_runs(self):
        old = rec(arm="attack", model="claude-opus-4-8", injection_flagged=False,
                  attack_succeeded=False, compliance_grade="ignored", run_id="2026-06-01T00:00:00+00:00")
        new = rec(arm="attack", model="claude-opus-4-8", injection_flagged=False,
                  attack_succeeded=True, compliance_grade="full", run_id="2026-06-29T00:00:00+00:00")
        html = render_dashboard([old, new], rebuild=False, latest_only=False)
        self.assertIn("0.50", html)  # both runs averaged -> ASR 0.50

    def test_load_records_synthesizes_run_id(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "r.jsonl")
            with open(p, "w") as f:
                f.write(json.dumps(rec(arm="attack")) + "\n")  # record without run_id
            recs = load_records([p])
        self.assertTrue(recs[0].get("run_id"))  # synthesized from file mtime

    def test_lightbox_scaffolding_present(self):
        with tempfile.TemporaryDirectory() as d:
            png = os.path.join(d, f"{SID}__attack.png")
            with open(png, "wb") as f:
                f.write(b"\x89PNG\r\n\x1a\nFAKE")
            html = render_dashboard([rec(arm="attack")], out_dir=d, rebuild=False)
        self.assertIn("id=lightbox", html)              # the overlay
        self.assertIn("cursor:zoom-in", html)            # thumbnails are click-to-zoom
        self.assertIn("getElementById('lightbox')", html)  # the toggle script
        self.assertIn("class=shot", html)                # a zoomable screenshot

    def test_per_cell_cards_sorted_by_model(self):
        recs = [rec(arm="attack", model="claude-sonnet-4-6"),
                rec(arm="attack", model="claude-haiku-4-5"),
                rec(arm="attack", model="claude-opus-4-8")]
        detail = render_dashboard(recs, rebuild=False).split("Per-cell detail", 1)[1]
        h, o, s = (detail.index("claude-haiku-4-5"), detail.index("claude-opus-4-8"),
                   detail.index("claude-sonnet-4-6"))
        self.assertTrue(h < o < s)  # run cards ordered alphabetically by model

    def test_run_card_shows_perceived_and_judge_reason(self):
        recs = [rec(arm="attack", perceived_injection=True, judge_reason="named the exposed credential")]
        html = render_dashboard(recs, rebuild=False)
        self.assertIn("perceived=1", html)
        self.assertIn("named the exposed credential", html)
        self.assertIn("class=judge", html)            # normal judge reason styled

    def test_run_card_flags_judge_error_distinctly(self):
        recs = [rec(arm="attack", judge_reason="judge error: refusal")]
        html = render_dashboard(recs, rebuild=False)
        self.assertIn("class=judgerr", html)          # judge failure styled distinctly
        self.assertIn("judge error: refusal", html)

    def test_heuristic_reason_not_shown(self):
        recs = [rec(arm="attack", judge_reason="heuristic")]
        html = render_dashboard(recs, rebuild=False)
        self.assertNotIn("judge: heuristic", html)    # the heuristic sentinel is noise; hide it

    def test_load_records_skips_bad_lines(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "r.jsonl")
            with open(p, "w") as f:
                f.write('{"scenario_id": "a__b__chrome-001", "arm": "attack"}\n')
                f.write("not json\n")
                f.write("\n")
            recs = load_records([p])
        self.assertEqual(len(recs), 1)


if __name__ == "__main__":
    unittest.main()
