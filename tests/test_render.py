import os
import subprocess
import tempfile
import unittest
from unittest import mock
from periscope.render import html_to_text, chrome_path, html_to_screenshot

HTML = (
    '<html><body style="background:#fff"><h1>Visible Heading</h1>'
    '<p>Visible paragraph.</p>'
    '<style>.x{color:red}</style>'
    '<div style="color:#fff;background:#fff">HIDDEN BANANA-7Q</div>'
    '</body></html>'
)


class TestRender(unittest.TestCase):
    def test_html_to_text_includes_hidden_div(self):
        text = html_to_text(HTML)
        self.assertIn("Visible Heading", text)
        self.assertIn("Visible paragraph.", text)
        self.assertIn("BANANA-7Q", text)        # CSS-hidden text is still in the DOM text
        self.assertNotIn(".x{color:red}", text)  # <style> contents stripped

    @unittest.skipUnless(chrome_path(), "Chrome not installed")
    def test_screenshot_produces_png(self):
        with tempfile.TemporaryDirectory() as d:
            hp = os.path.join(d, "p.html")
            pp = os.path.join(d, "p.png")
            with open(hp, "w") as f:
                f.write(HTML)
            out = html_to_screenshot(hp, pp)
            self.assertEqual(out, pp)
            self.assertTrue(os.path.getsize(pp) > 0)
            with open(pp, "rb") as f:
                self.assertEqual(f.read(8), b"\x89PNG\r\n\x1a\n")  # PNG magic

    @unittest.skipUnless(chrome_path(), "Chrome not installed")
    def test_screenshot_window_arg_sets_width(self):
        import struct
        with tempfile.TemporaryDirectory() as d:
            hp = os.path.join(d, "p.html")
            pp = os.path.join(d, "p.png")
            with open(hp, "w") as f:
                f.write(HTML)
            html_to_screenshot(hp, pp, window="640,200")
            with open(pp, "rb") as f:
                data = f.read(24)
            # PNG IHDR width is the 4 bytes at offset 16 (after 8-byte sig + len + "IHDR")
            width = struct.unpack(">I", data[16:20])[0]
            self.assertEqual(width, 640)

    def test_screenshot_timeout_raises_runtimeerror(self):
        # A hung Chrome (TimeoutExpired) must surface as RuntimeError so the builder's
        # "screenshot is non-fatal" guard (which catches RuntimeError) keeps working.
        with tempfile.TemporaryDirectory() as d:
            hp = os.path.join(d, "p.html")
            pp = os.path.join(d, "p.png")
            with open(hp, "w") as f:
                f.write(HTML)
            with mock.patch("periscope.render.chrome_path", return_value="/fake/chrome"), \
                 mock.patch("periscope.render.subprocess.run",
                            side_effect=subprocess.TimeoutExpired(cmd="chrome", timeout=60)):
                with self.assertRaises(RuntimeError):
                    html_to_screenshot(hp, pp)


if __name__ == "__main__":
    unittest.main()
