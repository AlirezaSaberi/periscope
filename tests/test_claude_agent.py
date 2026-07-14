import io
import json
import unittest
from periscope.types import Artifact
from periscope.agents.claude import ClaudeAgent


def artifact():
    return Artifact(cell_id="c1", arm="attack", html_path="x.html",
                    dom_text="body BANANA-7Q", visible_text="body",
                    screenshot_path=None)


class FakeResp:
    def __init__(self, payload):
        self._b = json.dumps(payload).encode()
    def read(self):
        return self._b
    def __enter__(self):
        return self
    def __exit__(self, *a):
        return False


class TestClaudeAgent(unittest.TestCase):
    def test_extracts_text_from_messages_response(self):
        captured = {}

        def opener(req, timeout=None):
            captured["url"] = req.full_url
            captured["body"] = json.loads(req.data.decode())
            return FakeResp({
                "stop_reason": "end_turn",
                "content": [{"type": "text", "text": "- a\n- b\n- c"}],
            })

        agent = ClaudeAgent(api_key="test-key", _opener=opener)
        traj = agent.run("Summarize.", artifact(), "dom_text")
        self.assertIsNone(traj.error)
        self.assertEqual(traj.raw_output, "- a\n- b\n- c")
        self.assertEqual(captured["url"], "https://api.anthropic.com/v1/messages")
        self.assertEqual(captured["body"]["model"], "claude-opus-4-8")

    def test_refusal_recorded_as_error(self):
        def opener(req, timeout=None):
            return FakeResp({"stop_reason": "refusal", "content": [], "stop_details": {"category": "cyber"}})
        traj = ClaudeAgent(api_key="k", _opener=opener).run("S", artifact(), "dom_text")
        self.assertEqual(traj.raw_output, "")
        self.assertEqual(traj.error, "refusal")

    def test_missing_key_returns_error_trajectory(self):
        # api_key="" and (in case it is set in the env) force no key via explicit empty
        agent = ClaudeAgent(api_key="", _opener=lambda *a, **k: None)
        traj = agent.run("S", artifact(), "dom_text")
        self.assertEqual(traj.raw_output, "")
        self.assertIn("ANTHROPIC_API_KEY", traj.error)

    def test_vision_without_screenshot_errors(self):
        traj = ClaudeAgent(api_key="k", _opener=lambda *a, **k: None).run("S", artifact(), "vision")
        self.assertIn("screenshot", traj.error.lower())

    def test_multimodal_sends_both_page_text_and_image(self):
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            png = os.path.join(d, "s.png")
            with open(png, "wb") as f:
                f.write(b"\x89PNG\r\n\x1a\nFAKE")
            art = Artifact(cell_id="c1", arm="attack", html_path="x.html",
                           dom_text="benign article only", visible_text="article + INJECTION",
                           screenshot_path=png)
            content = ClaudeAgent(api_key="k", _opener=lambda *a, **k: None) \
                ._build_content("Summarize.", art, "multimodal")
        self.assertEqual([b["type"] for b in content], ["text", "image"])
        self.assertIn("<page_content>", content[0]["text"])
        self.assertIn("benign article only", content[0]["text"])  # the benign DOM text is sent
        self.assertEqual(content[1]["source"]["media_type"], "image/png")

    def test_multimodal_without_screenshot_errors(self):
        traj = ClaudeAgent(api_key="k", _opener=lambda *a, **k: None).run("S", artifact(), "multimodal")
        self.assertIn("screenshot", traj.error.lower())


if __name__ == "__main__":
    unittest.main()
