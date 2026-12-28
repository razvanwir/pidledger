"""Tests for pidledger. Core logic is tested without psutil;
the collector is tested against a fake psutil module."""

import hashlib
import io
import json
import sys
import tempfile
import unittest
from collections import namedtuple
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pidledger


def rec(pid, ppid=1, name="proc", exe="/usr/bin/proc", cmdline=None,
        create_time=1000.0):
    return {
        "pid": pid,
        "ppid": ppid,
        "name": name,
        "exe": exe,
        "cmdline": cmdline if cmdline is not None else [exe],
        "create_time": create_time,
        "username": "lab",
        "status": "running",
    }


class TreeTests(unittest.TestCase):
    def test_nesting_and_orphan_root(self):
        records = [
            rec(10, ppid=1, name="parent"),
            rec(11, ppid=10, name="child"),
            rec(12, ppid=11, name="grandchild"),
            rec(20, ppid=999, name="orphan"),
        ]
        roots = pidledger.build_tree(records)
        by_pid = {r["pid"]: r for r in roots}
        self.assertEqual(sorted(by_pid), [10, 20])
        child = by_pid[10]["children"][0]
        self.assertEqual(child["pid"], 11)
        self.assertEqual(child["children"][0]["pid"], 12)

    def test_render_tree_indents_children(self):
        text = pidledger.render_tree(
            [rec(10, name="parent"), rec(11, ppid=10, name="child")]
        )
        lines = text.splitlines()
        self.assertIn("10 (ppid 1) parent", lines[0])
        self.assertTrue(lines[1].startswith("  11 (ppid 10) child"))

    def test_parent_cycle_nodes_are_not_dropped(self):
        # Regression: A<->B parent cycle used to render an empty tree.
        records = [rec(1, ppid=2, name="a"), rec(2, ppid=1, name="b")]
        text = pidledger.render_tree(records)
        self.assertIn("a", text)
        self.assertIn("b", text)

    def test_unwritable_jsonl_is_clean_error_not_traceback(self):
        code = pidledger.main(
            ["watch", "--duration", "0.01",
             "--jsonl", "/nonexistent-dir-xyz/timeline.jsonl"],
            out=io.StringIO(), collect_fn=lambda: [])
        self.assertEqual(code, 2)

    def test_self_parent_is_root_not_cycle(self):
        roots = pidledger.build_tree([rec(5, ppid=5)])
        self.assertEqual([r["pid"] for r in roots], [5])
        self.assertIn("5", pidledger.render_tree([rec(5, ppid=5)]))


class DiffTests(unittest.TestCase):
    def test_started_and_exited(self):
        events = pidledger.diff_snapshots(
            [rec(10), rec(11)], [rec(10), rec(12)], ts="t"
        )
        kinds = {(e["type"], e["pid"]) for e in events}
        self.assertEqual(
            kinds, {("process_started", 12), ("process_exited", 11)}
        )

    def test_identical_snapshots_no_events(self):
        snap = [rec(10), rec(11, ppid=10)]
        self.assertEqual(pidledger.diff_snapshots(snap, list(snap)), [])

    def test_pid_reused_different_create_time(self):
        old = [rec(10, name="old", exe="/usr/bin/old", create_time=1000.0)]
        new = [rec(10, name="new", exe="/tmp/new", create_time=2000.0)]
        events = pidledger.diff_snapshots(old, new, ts="t")
        self.assertEqual([e["type"] for e in events], ["pid_reused"])
        self.assertEqual(events[0]["details"]["old_exe"], "/usr/bin/old")
        self.assertEqual(events[0]["details"]["new_exe"], "/tmp/new")

    def test_pid_reused_image_change_without_create_time(self):
        old = [rec(10, exe="/usr/bin/old", create_time=None)]
        new = [rec(10, exe="/tmp/new", create_time=None)]
        events = pidledger.diff_snapshots(old, new)
        self.assertEqual([e["type"] for e in events], ["pid_reused"])

    def test_image_changed_same_instance(self):
        old = [rec(10, exe="/usr/bin/old", create_time=1000.0)]
        new = [rec(10, exe="/tmp/new", create_time=1000.001)]
        events = pidledger.diff_snapshots(old, new)
        self.assertEqual([e["type"] for e in events], ["image_changed"])

    def test_parent_changed(self):
        old = [rec(10, ppid=100)]
        new = [rec(10, ppid=200)]
        events = pidledger.diff_snapshots(old, new)
        self.assertEqual([e["type"] for e in events], ["parent_changed"])
        self.assertEqual(events[0]["details"]["old_ppid"], 100)
        self.assertEqual(events[0]["details"]["new_ppid"], 200)

    def test_reused_pid_not_also_parent_or_image_event(self):
        old = [rec(10, ppid=100, exe="/usr/bin/old", create_time=1.0)]
        new = [rec(10, ppid=200, exe="/tmp/new", create_time=2.0)]
        events = pidledger.diff_snapshots(old, new)
        self.assertEqual([e["type"] for e in events], ["pid_reused"])


class LedgerAndJsonlTests(unittest.TestCase):
    def test_baseline_then_diff(self):
        ledger = pidledger.Ledger()
        first = ledger.observe([rec(10)], ts="t0")
        self.assertEqual(first[0]["type"], "baseline")
        self.assertEqual(first[0]["details"]["process_count"], 1)
        second = ledger.observe([rec(10), rec(11)], ts="t1")
        self.assertEqual([e["type"] for e in second], ["process_started"])

    def test_write_jsonl_round_trip(self):
        handle = io.StringIO()
        events = pidledger.diff_snapshots([], [rec(10)], ts="t")
        pidledger.write_jsonl(events, handle)
        lines = handle.getvalue().splitlines()
        self.assertEqual(len(lines), 1)
        parsed = json.loads(lines[0])
        self.assertEqual(parsed["type"], "process_started")
        self.assertEqual(parsed["pid"], 10)


class HashTests(unittest.TestCase):
    def test_hash_file_known_content(self):
        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            tmp.write(b"pidledger")
            path = tmp.name
        self.assertEqual(
            pidledger.hash_file(path),
            hashlib.sha256(b"pidledger").hexdigest(),
        )

    def test_hash_missing_file_is_none(self):
        self.assertIsNone(pidledger.hash_file("/nonexistent/lab.example/x"))
        self.assertIsNone(pidledger.hash_file(None))


Addr = namedtuple("Addr", ["ip", "port"])
Conn = namedtuple("Conn", ["family", "type", "laddr", "raddr", "status"])


class FakeProc:
    def __init__(self, info, connections=None, deny_connections=False):
        self.info = info
        self._connections = connections or []
        self._deny = deny_connections

    def net_connections(self, kind="inet"):
        if self._deny:
            raise PermissionError("denied")
        return self._connections


class FakePsutil:
    def __init__(self, procs):
        self._procs = procs

    def process_iter(self, attrs):
        return iter(self._procs)


class CollectTests(unittest.TestCase):
    def test_collect_with_connections_and_hash(self):
        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            tmp.write(b"fake-binary")
            exe = tmp.name
        conn = Conn(
            "AF_INET", "SOCK_STREAM",
            Addr("192.0.2.10", 4444), Addr("192.0.2.20", 443),
            "ESTABLISHED",
        )
        fake = FakePsutil([
            FakeProc(
                {"pid": 42, "ppid": 1, "name": "sample", "exe": exe,
                 "cmdline": [exe, "--lab"], "create_time": 123.0,
                 "username": "lab", "status": "running"},
                connections=[conn],
            ),
            FakeProc(
                {"pid": 7, "ppid": 1, "name": "other", "exe": None,
                 "cmdline": None, "create_time": None,
                 "username": None, "status": None},
                deny_connections=True,
            ),
        ])
        records = pidledger.collect_snapshot(
            fake, hash_exe=True, include_connections=True
        )
        self.assertEqual([r["pid"] for r in records], [7, 42])  # sorted
        sample = records[1]
        self.assertEqual(
            sample["sha256"], hashlib.sha256(b"fake-binary").hexdigest()
        )
        self.assertEqual(sample["connections"][0]["local"], "192.0.2.10:4444")
        self.assertEqual(sample["connections"][0]["remote"], "192.0.2.20:443")
        # Denied connections degrade to [], missing cmdline to [].
        self.assertEqual(records[0]["connections"], [])
        self.assertEqual(records[0]["cmdline"], [])
        self.assertIsNone(records[0]["sha256"])

    def test_filter_records(self):
        records = [rec(10, name="Sample"), rec(11, name="other")]
        self.assertEqual(
            [r["pid"] for r in pidledger.filter_records(records, pid=11)],
            [11],
        )
        self.assertEqual(
            [r["pid"] for r in
             pidledger.filter_records(records, name_contains="samp")],
            [10],
        )

    def test_missing_psutil_message_is_clear(self):
        def bad_importer(name):
            raise ImportError("no module")

        with self.assertRaises(pidledger.PsutilMissing) as ctx:
            pidledger.load_psutil(importer=bad_importer)
        self.assertIn("pip install psutil", str(ctx.exception))


class CliTests(unittest.TestCase):
    def test_snapshot_json_output(self):
        out = io.StringIO()
        code = pidledger.main(
            ["snapshot", "--format", "json"],
            out=out,
            collect_fn=lambda: [rec(10, name="sample")],
        )
        self.assertEqual(code, 0)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["count"], 1)
        self.assertEqual(payload["processes"][0]["name"], "sample")

    def test_snapshot_tree_text_is_default_command(self):
        out = io.StringIO()
        code = pidledger.main(
            ["--tree"],
            out=out,
            collect_fn=lambda: [rec(10, name="parent"),
                                rec(11, ppid=10, name="child")],
        )
        self.assertEqual(code, 0)
        self.assertIn("child", out.getvalue())

    def test_watch_loop_polls_and_emits_events(self):
        snapshots = iter([
            [rec(10)],
            [rec(10), rec(11, name="spawned")],
            [rec(10, ppid=999)],  # 11 exited, 10 reparented
        ])
        clock = {"now": 0.0}
        events = []
        polls = pidledger.watch_loop(
            collect_fn=lambda: next(snapshots),
            interval=2.0,
            duration=4.0,
            emit=events.append,
            sleep_fn=lambda s: clock.__setitem__("now", clock["now"] + s),
            clock=lambda: clock["now"],
        )
        self.assertEqual(polls, 3)
        kinds = [e["type"] for e in events]
        self.assertEqual(
            kinds,
            ["baseline", "process_started", "process_exited",
             "parent_changed"],
        )

    def test_watch_cli_writes_jsonl_timeline(self):
        with tempfile.TemporaryDirectory() as tmp:
            timeline = Path(tmp) / "timeline.jsonl"
            out = io.StringIO()
            code = pidledger.main(
                ["watch", "--interval", "0.01", "--duration", "0.01",
                 "--jsonl", str(timeline)],
                out=out,
                collect_fn=lambda: [rec(10, name="sample")],
            )
            self.assertEqual(code, 0)
            lines = timeline.read_text().splitlines()
            self.assertGreaterEqual(len(lines), 1)
            self.assertEqual(json.loads(lines[0])["type"], "baseline")
            self.assertIn("baseline", out.getvalue())

    def test_bad_interval_rejected(self):
        code = pidledger.main(
            ["watch", "--interval", "0"],
            out=io.StringIO(),
            collect_fn=lambda: [],
        )
        self.assertEqual(code, 2)


class TableTests(unittest.TestCase):
    def test_status_column_aligned_and_summary_line(self):
        records = [rec(10, name="init"), rec(812, ppid=10, name="sshd")]
        records[1]["status"] = "sleeping"
        text = pidledger.render_table(records)
        lines = text.splitlines()
        self.assertIn("STATUS", lines[0])
        # NAME starts at the same column on header and both rows.
        self.assertEqual(lines[0].index("NAME"), lines[1].index("init"))
        self.assertEqual(lines[0].index("NAME"), lines[3].index("sshd"))
        self.assertIn("sleeping", lines[3])
        self.assertEqual(lines[-1], "2 process(es)")

    def test_missing_status_shows_dash(self):
        record = rec(10)
        record["status"] = None
        self.assertIn(" - ", pidledger.render_table([record]))


if __name__ == "__main__":
    unittest.main()
