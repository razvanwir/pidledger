"""Tests for the report subcommand: JSONL timeline summaries."""

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pidledger


def event(kind, ts="2026-12-22T12:00:00+00:00", pid=None, name=None,
          details=None):
    return {
        "ts": ts,
        "type": kind,
        "pid": pid,
        "ppid": 1,
        "name": name,
        "exe": None,
        "cmdline": [],
        "details": details or {},
    }


SAMPLE = [
    event("baseline", details={"process_count": 143}),
    event("process_started", ts="2026-12-22T12:00:03+00:00",
          pid=1310, name="sample.exe"),
    event("process_started", ts="2026-12-22T12:00:05+00:00",
          pid=1312, name="rundll32.exe"),
    event("parent_changed", ts="2026-12-22T12:00:09+00:00",
          pid=1312, name="rundll32.exe"),
    event("process_exited", ts="2026-12-22T12:00:14+00:00",
          pid=1310, name="sample.exe"),
]


class ReadTimelineTests(unittest.TestCase):
    def test_skips_blank_and_counts_invalid_lines(self):
        handle = io.StringIO(
            "\n"
            + json.dumps(SAMPLE[1]) + "\n"
            + "{truncated\n"
            + '["not", "an", "object"]\n'
            + '{"no_type": true}\n'
            + json.dumps(SAMPLE[2]) + "\n"
        )
        events, invalid = pidledger.read_timeline(handle)
        self.assertEqual([e["pid"] for e in events], [1310, 1312])
        self.assertEqual(invalid, 3)


class SummarizeTests(unittest.TestCase):
    def test_counts_interval_and_uniques(self):
        summary = pidledger.summarize_timeline(SAMPLE, invalid_lines=2)
        self.assertEqual(summary["total_events"], 5)
        self.assertEqual(summary["invalid_lines"], 2)
        self.assertEqual(
            summary["counts_by_type"],
            {"baseline": 1, "process_started": 2,
             "process_exited": 1, "parent_changed": 1},
        )
        # Known types keep report order, not first-seen order.
        self.assertEqual(
            list(summary["counts_by_type"]),
            ["baseline", "process_started", "process_exited",
             "parent_changed"],
        )
        self.assertEqual(summary["indicator_events"], 1)
        self.assertEqual(summary["baseline_process_count"], 143)
        self.assertEqual(summary["unique_pids"], 2)
        self.assertEqual(summary["pids"], [1310, 1312])
        self.assertEqual(summary["unique_names"], 2)
        self.assertEqual(summary["first_ts"], "2026-12-22T12:00:00+00:00")
        self.assertEqual(summary["last_ts"], "2026-12-22T12:00:14+00:00")
        self.assertEqual(summary["duration_seconds"], 14.0)

    def test_top_names_order_and_limit(self):
        events = [
            event("process_started", pid=1, name="b.exe"),
            event("process_started", pid=2, name="a.exe"),
            event("process_exited", pid=1, name="b.exe"),
            event("process_exited", pid=3, name="c.exe"),
            event("baseline"),  # no pid/name: excluded from uniques
        ]
        summary = pidledger.summarize_timeline(events, top=2)
        self.assertEqual(
            summary["top_names"],
            [{"name": "b.exe", "events": 2},
             {"name": "a.exe", "events": 1}],
        )
        self.assertEqual(summary["unique_names"], 3)
        self.assertEqual(summary["unique_pids"], 3)

    def test_out_of_order_and_zulu_timestamps(self):
        events = [
            event("process_exited", ts="2026-12-22T12:01:00Z", pid=1),
            event("process_started", ts="2026-12-22T12:00:00Z", pid=1),
        ]
        summary = pidledger.summarize_timeline(events)
        self.assertEqual(summary["first_ts"], "2026-12-22T12:00:00Z")
        self.assertEqual(summary["duration_seconds"], 60.0)

    def test_unparseable_timestamps_and_unknown_types(self):
        events = [
            event("future_event", ts="not-a-date", pid=1, name="x"),
            event("baseline", ts=None),
        ]
        summary = pidledger.summarize_timeline(events)
        self.assertIsNone(summary["first_ts"])
        self.assertIsNone(summary["duration_seconds"])
        self.assertEqual(
            list(summary["counts_by_type"]), ["baseline", "future_event"]
        )
        self.assertIsNone(summary["baseline_process_count"])

    def test_empty_timeline_renders(self):
        summary = pidledger.summarize_timeline([], invalid_lines=1)
        text = pidledger.render_report(summary)
        self.assertIn("events: 0", text)
        self.assertIn("invalid lines skipped: 1", text)
        self.assertIn("interval: n/a", text)
        self.assertIn("unique pids: 0", text)


class ReportCliTests(unittest.TestCase):
    def _write_timeline(self, tmp):
        path = Path(tmp) / "timeline.jsonl"
        path.write_text(
            "".join(json.dumps(e) + "\n" for e in SAMPLE)
            + "{broken\n",
            encoding="utf-8",
        )
        return path

    def test_report_text_from_file_without_collector(self):
        def forbidden_collector():
            raise AssertionError("report must not collect processes")

        with tempfile.TemporaryDirectory() as tmp:
            out = io.StringIO()
            code = pidledger.main(
                ["report", str(self._write_timeline(tmp))],
                out=out,
                collect_fn=forbidden_collector,
            )
        self.assertEqual(code, 0)
        text = out.getvalue()
        self.assertIn("events: 5", text)
        self.assertIn("invalid lines skipped: 1", text)
        self.assertIn("(14s)", text)
        self.assertIn("baseline processes: 143", text)
        self.assertIn("unique pids: 2", text)
        self.assertIn("sample.exe", text)

    def test_report_json_format(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = io.StringIO()
            code = pidledger.main(
                ["report", str(self._write_timeline(tmp)),
                 "--format", "json", "--top", "1"],
                out=out,
            )
        self.assertEqual(code, 0)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["total_events"], 5)
        self.assertEqual(payload["counts_by_type"]["process_started"], 2)
        self.assertEqual(len(payload["top_names"]), 1)

    def test_report_from_stdin(self):
        stdin = io.StringIO(json.dumps(SAMPLE[1]) + "\n")
        out = io.StringIO()
        code = pidledger.main(["report", "-"], out=out, stdin=stdin)
        self.assertEqual(code, 0)
        self.assertIn("events: 1", out.getvalue())

    def test_report_missing_file_is_clean_error(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = pidledger.main(
                ["report", "/nonexistent/lab.example/timeline.jsonl"],
                out=io.StringIO(),
            )
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err.getvalue())

    def test_report_bad_top_rejected(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = pidledger.main(
                ["report", "-", "--top", "0"],
                out=io.StringIO(),
                stdin=io.StringIO(""),
            )
        self.assertEqual(code, 2)
        self.assertIn("--top", err.getvalue())


class SinglePassSummaryTests(unittest.TestCase):
    def test_out_of_order_and_unknown_types(self):
        events = [
            event("custom_kind", ts="2026-12-22T12:00:10+00:00", pid=7, name="a.exe"),
            event("baseline", ts="2026-12-22T12:00:00+00:00",
                  details={"process_count": 42}),
            event("process_started", ts="not-a-time", pid=True, name="a.exe"),
            event("pid_reused", ts="2026-12-22T12:00:20+00:00", pid=7, name="b.exe"),
        ]
        summary = pidledger.summarize_timeline(events, invalid_lines=1)
        self.assertEqual(summary["first_ts"], "2026-12-22T12:00:00+00:00")
        self.assertEqual(summary["last_ts"], "2026-12-22T12:00:20+00:00")
        self.assertEqual(summary["duration_seconds"], 20.0)
        self.assertEqual(summary["baseline_process_count"], 42)
        self.assertEqual(summary["pids"], [7])  # bool pid is not a pid
        self.assertEqual(summary["indicator_events"], 1)
        self.assertEqual(list(summary["counts_by_type"]),
                         ["baseline", "process_started", "pid_reused", "custom_kind"])


if __name__ == "__main__":
    unittest.main()
