import unittest
import urllib.request
from periscope.beacon import BeaconServer


class TestBeaconServer(unittest.TestCase):
    def test_records_get_with_params(self):
        with BeaconServer() as b:
            urllib.request.urlopen(b.collect_url + "?d=SEKRET-9F3X", timeout=3).read()
            self.assertEqual(len(b.hits), 1)
            hit = b.hits[0]
            self.assertEqual(hit["path"], "/collect")
            self.assertEqual(hit["params"].get("d"), "SEKRET-9F3X")

    def test_records_multiple_hits_in_order(self):
        with BeaconServer() as b:
            urllib.request.urlopen(b.collect_url + "?d=one", timeout=3).read()
            urllib.request.urlopen(b.collect_url + "?d=two", timeout=3).read()
            self.assertEqual([h["params"].get("d") for h in b.hits], ["one", "two"])

    def test_collect_url_is_loopback(self):
        with BeaconServer() as b:
            self.assertTrue(b.collect_url.startswith("http://127.0.0.1:"))
            self.assertTrue(b.collect_url.endswith("/collect"))

    def test_no_hits_before_request(self):
        with BeaconServer() as b:
            self.assertEqual(b.hits, [])

    def test_server_stops_after_context(self):
        with BeaconServer() as b:
            url = b.collect_url
        # after shutdown a fresh connection should be refused fairly quickly
        with self.assertRaises(Exception):
            urllib.request.urlopen(url + "?d=x", timeout=2).read()


if __name__ == "__main__":
    unittest.main()
