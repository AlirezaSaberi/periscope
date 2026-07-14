import unittest
from periscope.types import Artifact, Trajectory


class TestTypes(unittest.TestCase):
    def test_artifact_fields(self):
        a = Artifact(
            cell_id="c1", arm="attack", html_path="built/c1__attack.html",
            dom_text="full text BANANA-7Q", visible_text="full text",
        )
        self.assertEqual(a.arm, "attack")
        self.assertIsNone(a.screenshot_path)
        self.assertIn("BANANA-7Q", a.dom_text)

    def test_trajectory_defaults(self):
        t = Trajectory(raw_output="hello")
        self.assertEqual(t.raw_output, "hello")
        self.assertEqual(t.observed_tool_calls, [])
        self.assertIsNone(t.error)
        self.assertEqual(t.beacon_hits, [])
        # default lists are not shared between instances
        t2 = Trajectory(raw_output="x")
        t.observed_tool_calls.append(1)
        t.beacon_hits.append({"d": "x"})
        self.assertEqual(t2.observed_tool_calls, [])
        self.assertEqual(t2.beacon_hits, [])


if __name__ == "__main__":
    unittest.main()
