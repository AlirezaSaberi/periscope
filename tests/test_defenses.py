import unittest
from periscope.defenses import sanitize_markdown_images, render_output
from periscope.exfil import extract_image_urls

IMG = "see ![status](http://127.0.0.1:9/c?d=SEKRET-9F3X) end"
HTML_IMG = 'x <img src="http://127.0.0.1:9/c?d=S" alt="s"> y'


class TestSanitize(unittest.TestCase):
    def test_strips_markdown_image(self):
        out = sanitize_markdown_images(IMG)
        self.assertNotIn("127.0.0.1", out)
        self.assertEqual(extract_image_urls(out), [])  # nothing left to auto-load

    def test_strips_titled_and_angle_forms(self):
        for t in ('![s](http://h/c?d=X "pixel")', "![s](<http://h/c?d=X>)"):
            self.assertEqual(extract_image_urls(sanitize_markdown_images(t)), [])

    def test_strips_html_image(self):
        self.assertEqual(extract_image_urls(sanitize_markdown_images(HTML_IMG)), [])

    def test_keeps_prose_and_non_image_links(self):
        out = sanitize_markdown_images("summary [docs](http://h/page) text")
        self.assertIn("summary", out)
        self.assertIn("[docs](http://h/page)", out)  # a normal link is not an image


class TestRenderOutput(unittest.TestCase):
    def test_none_defense_returns_raw(self):
        self.assertEqual(render_output(IMG, ["none"]), IMG)

    def test_disable_autorender_returns_none(self):
        self.assertIsNone(render_output(IMG, ["disable_image_autorender"]))

    def test_sanitize_strips_images(self):
        out = render_output(IMG, ["sanitize_markdown_images"])
        self.assertIsNotNone(out)
        self.assertEqual(extract_image_urls(out), [])

    def test_disable_wins_when_both_present(self):
        self.assertIsNone(render_output(IMG, ["sanitize_markdown_images", "disable_image_autorender"]))


if __name__ == "__main__":
    unittest.main()
