"""Zajszűrt tartalom-hash és méretkülönbség-jelzés (app/contentdiff.py)."""
import unittest

from app import contentdiff


class StripNoiseTest(unittest.TestCase):
    def test_strips_script_style_comment_and_tags(self):
        html = "<html><!-- comment --><head><style>.a{color:red}</style></head>" \
               "<body><script>var x = Math.random();</script><p>Hello  world</p></body></html>"
        self.assertEqual(contentdiff.strip_noise(html), "Hello world")

    def test_nested_tag_boundaries_not_merged_into_words(self):
        html = "<p>Hello</p><p>World</p>"
        self.assertEqual(contentdiff.strip_noise(html), "Hello World")

    def test_empty_input(self):
        self.assertEqual(contentdiff.strip_noise(""), "")
        self.assertEqual(contentdiff.strip_noise(None), "")


class ContentHashTest(unittest.TestCase):
    def test_stable_and_deterministic(self):
        a = contentdiff.content_hash("hello world")
        b = contentdiff.content_hash("hello world")
        self.assertEqual(a, b)
        self.assertEqual(len(a), 64)   # sha256 hexdigest

    def test_different_text_different_hash(self):
        self.assertNotEqual(contentdiff.content_hash("hello"), contentdiff.content_hash("world"))

    def test_empty_is_none(self):
        self.assertIsNone(contentdiff.content_hash(""))

    def test_ignores_noise_through_strip_noise(self):
        html_a = "<p>Hello world</p><script>var a=1;</script>"
        html_b = "<p>Hello world</p><script>var a=2;</script>"
        self.assertEqual(
            contentdiff.content_hash(contentdiff.strip_noise(html_a)),
            contentdiff.content_hash(contentdiff.strip_noise(html_b)),
        )


class DiffFindingTest(unittest.TestCase):
    def test_small_change_is_info(self):
        f = contentdiff.diff_finding(1000, 1050)
        self.assertEqual(f["severity"], "info")
        self.assertEqual(f["old_len"], 1000)
        self.assertEqual(f["new_len"], 1050)

    def test_large_change_is_low(self):
        f = contentdiff.diff_finding(1000, 100)
        self.assertEqual(f["severity"], "low")

    def test_bilingual_fields_present(self):
        f = contentdiff.diff_finding(500, 500)
        for key in ("title", "title_en", "evidence", "evidence_en"):
            self.assertIn(key, f)
            self.assertTrue(f[key])

    def test_handles_none_lengths(self):
        f = contentdiff.diff_finding(None, 300)
        self.assertEqual(f["old_len"], 0)
        self.assertEqual(f["severity"], "low")


if __name__ == "__main__":
    unittest.main()
