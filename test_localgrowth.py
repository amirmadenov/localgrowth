"""Tests use synthetic snapshots and temporary trees, never a user's home."""

from contextlib import contextmanager
import errno
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import localgrowth as tool

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "localgrowth.py"


class CLI(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.base = Path(t.name)
        self.root = self.base / "local-root"
        self.root.mkdir()
        self.before = self.base / "before.json"
        self.after = self.base / "after.json"
        self.label = "private project label"

    def cli(self, *args, code=0):
        p = subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            cwd=self.base, encoding="utf-8", capture_output=True, timeout=8,
        )
        self.assertEqual(p.returncode, code, p.stdout + p.stderr)
        self.assertNotIn("Traceback", p.stderr)
        return p.stdout or p.stderr

    def put(self, path, data):
        p = self.root / path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        return p

    def snapshot(self, file, *opts, label=None, code=0):
        out = self.cli("snapshot", self.root, "--label", label or self.label, "--out", file, *opts, code=code)
        self.assertTrue(file.is_file())
        return out, json.loads(file.read_text("utf-8"))

    def diff(self, *opts, code=0):
        return self.cli("diff", self.before, self.after, *opts, code=code)

    def test_demo_has_no_root_and_metric_is_explicit(self):
        out = self.cli("demo", "--format", "json")
        body = json.loads(out)
        self.assertEqual(body["metric"], "logical")
        self.assertEqual(body["net"], body["after"] - body["before"])
        self.assertEqual(body["net"], body["growth"] - body["decrease"])
        self.assertIn("tool-cache", body["top_growth"][0]["area"])
        self.assertIn("explicit directory", self.cli("snapshot", "--help"))

    def test_snapshot_sums_without_double_counting(self):
        self.put("a/b/c/file", b"abc")
        self.put("a/b/f", b"12")
        self.put("a/f", b"x")
        self.put("zero-byte", b"")
        summary, s = self.snapshot(self.before)
        observed = {tuple(item["path"]): item["logical"] for item in s["buckets"]}
        self.assertEqual(observed, {(): 0, ("a",): 1, ("a", "b"): 5})
        self.assertIn("6 B logical across 4 files", summary)
        self.assertIn("COMPLETE", self.cli("inspect", self.before))

    def test_growth_shrink_and_new_folder_with_top_limit(self):
        self.put("grow/secret-name-A", b"11")
        self.put("vanish/secret-name-B", b"111")
        self.put("flat/secret-name-C", b"1111")
        self.snapshot(self.before)
        self.put("grow/secret-name-A", b"1111111")
        (self.root / "vanish/secret-name-B").unlink()
        self.put("new/secret-name-D", b"1111")
        self.snapshot(self.after)
        result = json.loads(self.diff("--format", "json", "--top", "1"))
        self.assertEqual([result[k] for k in ("before", "after", "net", "growth", "decrease")], [9, 15, 6, 9, 3])
        self.assertEqual(result["growing_areas"], 2)
        self.assertEqual(result["shrinking_areas"], 1)
        self.assertEqual(len(result["top_growth"]), 1)
        self.assertIn("grow", result["top_growth"][0]["area"])

    def test_safe_anonymous_report_omits_identifiers_in_all_formats(self):
        secret_path = "internal-folder-a733"
        self.put(secret_path + "/internal-filename", b"PRIVATE-CONTENT")
        _, old = self.snapshot(self.before)
        self.put(secret_path + "/internal-filename", b"private")
        self.snapshot(self.after)
        local = self.before.read_text("utf-8")
        self.assertIn(secret_path, local)
        for value in (str(self.root), "internal-filename", "PRIVATE-CONTENT"):
            self.assertNotIn(value, local)
        self.assertIn(secret_path, self.diff())
        for output in ("text", "markdown", "html", "json"):
            rendered = self.diff("--share", "--format", output)
            for value in (secret_path, self.label, old["captured_utc"], str(self.root)):
                self.assertNotIn(value, rendered)
            self.assertIn("Shrinking area 1", rendered)

    def test_links_are_not_followed_or_counted_as_files(self):
        outside = self.base / "outside"
        outside.mkdir()
        target = outside / "content"
        target.write_bytes(b"abcdef")
        try:
            (self.root / "shortcut").symlink_to(outside, target_is_directory=True)
            (self.root / "file-link").symlink_to(target)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable")
        self.put("allowed", b"a")
        _, s = self.snapshot(self.before)
        self.assertEqual(s["skips"]["link"], 2)
        self.assertEqual(sum(row["logical"] for row in s["buckets"]), 1)
        self.cli("snapshot", self.root / "shortcut", "--label", "y", "--out", self.after, code=2)
        self.assertFalse(self.after.exists())

    @unittest.skipUnless(hasattr(os, "mkfifo"), "named pipes unavailable")
    def test_special_file_and_snapshot_fifo_handled_without_blocking(self):
        path = self.root / "pipe"
        os.mkfifo(path)
        _, s = self.snapshot(self.before)
        self.assertEqual(s["skips"]["special"], 1)
        self.assertFalse(s["buckets"])
        self.cli("inspect", path, code=2)

    def test_hard_links_are_counted_per_path_with_warning(self):
        original = self.put("a/original", b"1234")
        alias = self.root / "a" / "alias"
        try:
            os.link(original, alias)
        except (OSError, NotImplementedError):
            self.skipTest("hard links unavailable")
        _, s = self.snapshot(self.before)
        self.assertEqual(s["buckets"][0]["hardlinks"], 2)
        self.assertEqual(s["buckets"][0]["logical"], 8)

    def test_output_does_not_overwrite_or_land_inside_tree(self):
        existing = self.base / "original.json"
        existing.write_text("keep", encoding="utf-8")
        bad = self.root / "bad.json"
        for dest in (existing, bad):
            self.cli("snapshot", self.root, "--label", "x", "--out", dest, code=2)
        self.assertEqual(existing.read_text("utf-8"), "keep")
        self.assertFalse(bad.exists())
        self.cli("demo", "--format", "html", "--out", existing, code=2)
        self.assertEqual(existing.read_text("utf-8"), "keep")

    def test_partial_snapshot_cannot_claim_growth_or_free_space(self):
        self.put("a", b"abc")
        self.put("b", b"def")
        self.snapshot(self.before)
        summary, s = self.snapshot(self.after, "--max-entries", "1", code=3)
        self.assertEqual(s["stopped"], "entry limit")
        self.assertIn("PARTIAL", summary)
        self.assertIn("PARTIAL", self.cli("inspect", self.after, code=3))
        out = self.diff("--share", code=2)
        self.assertIn("Incomplete snapshot", out)
        self.assertNotIn("Decrease:", out)

    def test_mismatched_label_or_depth_and_reversed_order_are_rejected(self):
        self.snapshot(self.before)
        _, newer = self.snapshot(self.after, label="different")
        self.assertIn("same root label", self.diff(code=2))
        newer.update(label=self.label, depth=3)
        self.after.write_text(json.dumps(newer), encoding="utf-8")
        self.assertIn("--depth", self.diff(code=2))
        newer.update(depth=2, captured_utc="2000-01-01T00:00:00Z")
        self.after.write_text(json.dumps(newer), encoding="utf-8")
        self.assertIn("older snapshot first", self.diff(code=2))

    def test_names_with_control_chars_are_escaped_for_terminal(self):
        if os.name == "nt":
            self.skipTest("Windows forbids this fixture filename")
        self.snapshot(self.before)
        self.put("hello\x1b[31m\nworld/file.txt", b"12")
        self.snapshot(self.after)
        out = self.diff()
        self.assertNotIn("\x1b", out)
        self.assertIn(r"hello\u{001b}[31m\u{000a}world", out)

    def test_empty_scan_is_zero_but_allocation_is_not_guessed(self):
        self.snapshot(self.before)
        self.snapshot(self.after)
        self.assertIn("Net: 0 B", self.diff())
        self.assertIn("Allocated bytes unavailable", self.diff("--metric", "allocated", code=2))

    def test_allocated_metric_matches_stat_or_explicitly_fails(self):
        target = self.put("sparse", b"")
        with target.open("r+b") as f:
            f.truncate(256 * 1024)
        _, old = self.snapshot(self.before)
        self.put("sparse", b"abc")
        _, new = self.snapshot(self.after)
        if hasattr(target.stat(), "st_blocks"):
            result = json.loads(self.diff("--metric", "allocated", "--format", "json"))
            self.assertEqual(result["net"], new["buckets"][0]["allocated"] - old["buckets"][0]["allocated"])
            self.assertEqual(result["after"], os.lstat(target).st_blocks * 512)
        else:
            self.assertIn("unavailable", self.diff("--metric", "allocated", code=2))

    def test_malformed_json_rejected_cleanly(self):
        for data in (b"garbage", b'{"dup":1,"dup":2}', b"\xff", b"[" * 1200 + b"]" * 1200):
            self.before.write_bytes(data)
            self.cli("inspect", self.before, code=2)
        with self.before.open("wb") as output:
            output.truncate(tool.MAX_BYTES + 1)
        self.assertIn("exceeds", self.cli("inspect", self.before, code=2))


class Scanner(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root = Path(t.name)
        (self.root / "sample.txt").write_text("synthetic", encoding="utf-8")

    def test_file_contents_and_subprocess_are_never_opened(self):
        if not tool.USE_DIR_FD:
            self.skipTest("fd-based walk unavailable on this host")
        real_open = os.open
        opened = []

        def guarded(path, flags, *args, **kwargs):
            self.assertTrue(flags & os.O_DIRECTORY)
            self.assertTrue(flags & os.O_NOFOLLOW)
            opened.append(path)
            return real_open(path, flags, *args, **kwargs)

        with patch("builtins.open", side_effect=AssertionError("opened file contents")), \
             patch("subprocess.run", side_effect=AssertionError("spawned external command")), \
             patch.object(tool.os, "open", side_effect=guarded):
            result = tool.Scanner(self.root, 2, 100, 10).snapshot("fixture", os.lstat(self.root))
        self.assertEqual(result["buckets"][0]["logical"], 9)
        self.assertEqual(opened, [self.root])

    def test_permissions_or_vanished_folders_are_partial(self):
        original = tool.open_dir
        bad = self.root / "private"
        bad.mkdir()

        @contextmanager
        def fake(path, expected, *, parent=None):
            if Path(path).name == "private":
                raise PermissionError(errno.EACCES, "synthetic path")
            with original(path, expected, parent=parent) as directory:
                yield directory

        with patch.object(tool, "open_dir", fake):
            s = tool.Scanner(self.root, 2, 100, 10).snapshot("fixture", os.lstat(self.root))
        self.assertEqual(s["skips"]["unreadable"], 1)
        self.assertFalse(tool.complete(s))
        self.assertNotIn("synthetic path", tool.render_snapshot(s))

    def test_mutated_directory_marker_produces_partial_output(self):
        real_scandir = os.scandir

        @contextmanager
        def mutating(path):
            with real_scandir(path) as entries:
                yield entries
            original = self.root.stat()
            os.utime(self.root, ns=(original.st_atime_ns, original.st_mtime_ns + 2_000_000_000))

        with patch.object(tool.os, "scandir", mutating):
            s = tool.Scanner(self.root, 2, 100, 10).snapshot("fixture", os.lstat(self.root))
        self.assertEqual(s["skips"]["changed"], 1)
        self.assertFalse(tool.complete(s))

    def test_directory_fallback_handles_an_ordinary_tree(self):
        child = self.root / "nested"
        child.mkdir()
        (child / "data").write_bytes(b"hello")
        with patch.object(tool, "USE_DIR_FD", False):
            s = tool.Scanner(self.root, 2, 100, 10).snapshot("fixture", os.lstat(self.root))
        self.assertTrue(tool.complete(s))
        self.assertEqual(sum(row["logical"] for row in s["buckets"]), 14)

    def test_time_budget_only_creates_partial_snapshot(self):
        with patch.object(tool.time, "monotonic", side_effect=[0.0, 2.0]):
            s = tool.Scanner(self.root, 2, 100, 1).snapshot("fixture", os.lstat(self.root))
        self.assertEqual(s["stopped"], "time limit")
        self.assertFalse(tool.complete(s))

    def test_allocation_unknown_and_windows_reparse_attributes(self):
        self.assertEqual(tool.file_bytes(SimpleNamespace(st_size=7)), (7, None))
        self.assertEqual(tool.file_bytes(SimpleNamespace(st_size=7, st_blocks=3)), (7, 1536))
        reparse = SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=0x400)
        self.assertTrue(tool.is_link(reparse))
        self.assertTrue(tool.is_offline(SimpleNamespace(st_file_attributes=0x400000)))

    def test_device_check_skips_descending_to_other_filesystem(self):
        temp = self.root / "external"
        temp.mkdir()
        details = SimpleNamespace(**{
            k: getattr(temp.stat(), k) for k in ("st_ino", "st_mode", "st_mtime_ns")
        })
        details.st_dev = self.root.stat().st_dev + 10

        @contextmanager
        def fake(path, expected, *, parent=None):
            if path != self.root:
                raise AssertionError("crossed device boundary")
            yield None, [SimpleNamespace(path=temp, name=temp.name, stat=lambda **_: details)]

        with patch.object(tool, "open_dir", fake), patch.object(tool.os, "lstat", return_value=details):
            s = tool.Scanner(self.root, 2, 100, 10).snapshot("fixture", self.root.stat())
        self.assertEqual(s["skips"]["other_device"], 1)


class Format(unittest.TestCase):
    def test_snapshot_validation_rejects_path_traversal_and_impostor_counts(self):
        changes = [
            {"path": [".."]}, {"path": ["/absolute"]}, {"path": ["a\x00b"]},
            {"path": ["deep", "nested", "third"]}, {"files": True},
            {"allocated": -1}, {"logical": 1.5}, {"hardlinks": 10000},
        ]
        for change in changes:
            before, _ = tool.demo()
            before["buckets"][0].update(change)
            with self.subTest(change=change), self.assertRaises(tool.Problem):
                tool.validate(before)

    def test_folder_name_html_or_markdown_injection_is_literal(self):
        before, after = tool.demo()
        payload = "<img src=x onerror=alert(1)>"
        after["label"] = before["label"] = "literal <unsafe>"
        after["buckets"][0]["path"] = [payload, "pipe|[x](https://unit.invalid)"]
        named = tool.compare(before, after, "logical", 10, False)
        html = tool.render_html(named)
        md = tool.render_markdown(named)
        self.assertIn("&lt;img", html)
        self.assertIn("&lt;img", md)
        self.assertIn(r"pipe\|", md)
        self.assertNotIn("https://unit.invalid", md)

        class Tags(HTMLParser):
            def __init__(self):
                super().__init__()
                self.tags = []

            def handle_starttag(self, tag, attrs):
                self.tags.append(tag)
                for attr, _ in attrs:
                    if attr in ("href", "src") or attr.startswith("on"):
                        raise AssertionError(attr)

        parser = Tags()
        parser.feed(html)
        self.assertNotIn("img", parser.tags)
        self.assertNotIn("script", parser.tags)
        self.assertIn("default-src 'none'", html)

    def test_move_has_zero_net_but_shows_two_directions(self):
        before, _ = tool.demo()
        after, _ = tool.demo()
        after["buckets"][0]["path"] = ["renamed", "folder"]
        report = tool.compare(before, after, "logical", 1, True)
        self.assertEqual(report["net"], 0)
        self.assertGreater(report["growth"], 0)
        self.assertEqual(report["growth"], report["decrease"])


if __name__ == "__main__":
    unittest.main()
