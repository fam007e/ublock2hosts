import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import convert
from convert import (
    covered_by,
    domain_drop_percent,
    extract_hosts_domains,
    parse_filters,
    read_domain_count,
    resolve_blocks,
)


class ConvertTests(unittest.TestCase):
    def test_empty_and_garbage_bodies_yield_no_rules(self):
        for text in ("", "<html><body>Not Found</body></html>", "  \n"):
            block, allow = parse_filters(text, True)
            self.assertEqual(block, set())
            self.assertEqual(allow, set())

    def test_whole_domain_rules_and_duplicates(self):
        first = parse_filters("||ads.example.com^\n||ads.example.com^$third-party", True)
        second = parse_filters("||ads.example.com^", True)

        self.assertEqual(first[0], {"ads.example.com"})
        self.assertEqual(second[0], {"ads.example.com"})
        self.assertEqual(first[0] | second[0], {"ads.example.com"})

    def test_unwanted_rules_are_dropped(self):
        text = "\n".join([
            "example.com##.ad",
            "example.com#%#//scriptlet()",
            "||ads.example.com^$domain=example.org",
            "||*.example.com^",
        ])
        block, allow = parse_filters(text, True)

        self.assertEqual(block, set())
        self.assertEqual(allow, set())

    def test_allow_covers_domain_and_subdomains(self):
        allow = {"example.com"}

        self.assertTrue(covered_by("example.com", allow))
        self.assertTrue(covered_by("www.example.com", allow))
        self.assertFalse(covered_by("notexample.com", allow))

    def test_custom_allow_wins_over_custom_block(self):
        custom_allow = {"example.com"}
        custom_block = {"example.com", "sub.example.com", "tracker.example.net"}
        final = resolve_blocks(set(), set(), custom_block, custom_allow)

        self.assertEqual(final, {"tracker.example.net"})

    def test_custom_block_overrides_filter_exception_but_not_custom_allow(self):
        final = resolve_blocks(
            {"ads.example.com", "track.example.net"},
            {"example.com"},
            {"ads.example.com", "safe.example.org"},
            {"example.org"},
        )

        self.assertEqual(final, {"ads.example.com", "track.example.net"})

    def test_extracts_hosts_and_bare_hostname_excludes(self):
        text = "\n".join([
            "# comment",
            "0.0.0.0 ads.example.com",
            "127.0.0.1 tracker.example.com",
            "bare.example.net",
            "localhost",
        ])

        self.assertEqual(
            extract_hosts_domains(text),
            {"ads.example.com", "tracker.example.com", "bare.example.net"},
        )

    def test_domain_count_baseline_and_drop_calculation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "hosts.txt"
            self.assertIsNone(read_domain_count(path))

            path.write_text("# Generated today\n# Domains: 100\n")
            self.assertEqual(read_domain_count(path), 100)

            path.write_text("# no domain count\n")
            self.assertIsNone(read_domain_count(path))

        self.assertAlmostEqual(domain_drop_percent(89, 100), 11)
        self.assertIsNone(domain_drop_percent(101, 100))
        self.assertIsNone(domain_drop_percent(0, 0))

    def test_drop_guard_aborts_without_overwriting_and_supports_override(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sources.txt").write_text("https://filters.example/list\n")
            (root / "excludes.txt").write_text("")
            output = root / "generated-hosts.txt"
            previous_output = "# Generated yesterday\n# Domains: 100\nprevious data\n"
            output.write_text(previous_output)
            (root / "hosts.txt").write_text("# Domains: 1000\n")

            def run(args, count=80):
                stderr = io.StringIO()
                with patch.object(convert, "ROOT", root), \
                        patch.object(
                            convert.sys,
                            "argv",
                            ["convert.py", "--out", output.name, *args],
                        ), patch.object(
                            convert,
                            "fetch",
                            return_value="\n".join(
                                f"||ads{i}.example.com^" for i in range(count)
                            ),
                        ), \
                        contextlib.redirect_stderr(stderr):
                    result = convert.main()
                return result, stderr.getvalue()

            result, stderr = run([])
            self.assertEqual(result, 1)
            self.assertIn("domain count fell from 100 to 80 (20.00%)", stderr)
            self.assertIn("--max-drop 20", stderr)
            self.assertEqual(output.read_text(), previous_output)

            result, _ = run(["--max-drop", "15"])
            self.assertEqual(result, 1)
            self.assertEqual(output.read_text(), previous_output)

            result, _ = run(["--max-drop", "0"])
            self.assertEqual(result, 1)
            self.assertEqual(output.read_text(), previous_output)

            result, _ = run(["--max-drop", "20"])
            self.assertEqual(result, 0)
            self.assertIn("# Domains: 80", output.read_text())

            output.write_text(previous_output)
            result, _ = run(["--max-drop", "10"], count=90)
            self.assertEqual(result, 0)
            self.assertIn("# Domains: 90", output.read_text())

            output.write_text("# Generated yesterday\n# Domains: 44\n")
            result, stderr = run([], count=39)
            self.assertEqual(result, 1)
            self.assertIn("domain count fell from 44 to 39 (11.36%)", stderr)
            self.assertIn("--max-drop 11.37", stderr)

            result, stderr = run(["--max-drop", "11.37"], count=39)
            self.assertEqual(result, 0)
            self.assertIn("domain-count drop check passed", stderr)
            self.assertIn("# Domains: 39", output.read_text())

    def test_negative_max_drop_is_rejected(self):
        with patch.object(convert.sys, "argv", ["convert.py", "--max-drop", "-1"]), \
                contextlib.redirect_stderr(io.StringIO()), \
                self.assertRaises(SystemExit) as exc:
            convert.main()
        self.assertEqual(exc.exception.code, 2)

    def test_drop_guard_skips_missing_baseline_and_allows_growth(self):
        for baseline in (None, "not a hosts file\n"):
            with self.subTest(baseline=baseline), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "sources.txt").write_text("https://filters.example/list\n")
                (root / "excludes.txt").write_text("")
                if baseline is not None:
                    (root / "hosts.txt").write_text(baseline)
                stderr = io.StringIO()
                with patch.object(convert, "ROOT", root), \
                        patch.object(convert.sys, "argv", ["convert.py"]), \
                        patch.object(
                            convert,
                            "fetch",
                            return_value="||ads.example.com^\n",
                        ), contextlib.redirect_stderr(stderr):
                    result = convert.main()
                self.assertEqual(result, 0)
                self.assertIn("domain-count drop check skipped", stderr.getvalue())

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sources.txt").write_text("https://filters.example/list\n")
            (root / "excludes.txt").write_text("")
            (root / "hosts.txt").write_text("# Domains: 1\n")
            stderr = io.StringIO()
            with patch.object(convert, "ROOT", root), \
                    patch.object(convert.sys, "argv", ["convert.py"]), \
                    patch.object(
                        convert,
                        "fetch",
                        return_value="||ads.example.com^\n||tracker.example.com^\n",
                    ), contextlib.redirect_stderr(stderr):
                result = convert.main()
            self.assertEqual(result, 0)
            self.assertIn("# Domains: 2", (root / "hosts.txt").read_text())

    def test_failed_filter_source_does_not_change_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sources = tmp_path / "sources.txt"
            excludes = tmp_path / "excludes.txt"
            output = tmp_path / "hosts.txt"
            sources.write_text("https://filters.example/list\n")
            excludes.write_text("")
            output.write_text("existing output\n")

            with patch.object(convert.sys, "argv", [
                "convert.py",
                "--sources", str(sources),
                "--excludes", str(excludes),
                "--out", str(output),
            ]), patch.object(convert, "fetch", side_effect=OSError("network down")), \
                    contextlib.redirect_stderr(io.StringIO()):
                result = convert.main()

            self.assertEqual(result, 1)
            self.assertEqual(output.read_text(), "existing output\n")

    def test_exclude_summary_reports_failed_feeds(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sources = tmp_path / "sources.txt"
            excludes = tmp_path / "excludes.txt"
            output = tmp_path / "hosts.txt"
            sources.write_text("https://filters.example/list\n")
            excludes.write_text(
                "https://exclude.example/working\n"
                "https://exclude.example/unavailable\n"
            )
            output.write_text("# Domains: 1\n")

            def fake_fetch(src):
                if src == "https://filters.example/list":
                    return "||ads.example.com^\n"
                if src == "https://exclude.example/working":
                    return "0.0.0.0 tracker.example.com\n"
                raise OSError("network down")

            stderr = io.StringIO()
            with patch.object(convert, "ROOT", tmp_path), \
                    patch.object(convert.sys, "argv", [
                "convert.py",
                "--sources", sources.name,
                "--excludes", excludes.name,
            ]), patch.object(convert, "fetch", side_effect=fake_fetch), \
                    contextlib.redirect_stderr(stderr):
                result = convert.main()

            self.assertEqual(result, 0)
            self.assertIn(
                "Exclude feeds: 1/2 fetched; 1 failed; 1 unique domains parsed",
                stderr.getvalue(),
            )
            self.assertIn("0.0.0.0 ads.example.com", output.read_text())


if __name__ == "__main__":
    unittest.main()
