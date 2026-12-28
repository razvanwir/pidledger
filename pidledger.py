#!/usr/bin/env python3
"""pidledger - process registry for malware analysis in your own lab.

Polls running processes with psutil and records what changed between
polls: processes started/exited, a PID reused by a different process,
a parent that changed, or an image path that changed under the same
PID. Those last three are migration-style indicators worth a second
look during detonation analysis - they are signals, not proof.

Defensive use only: run it on machines and samples you own or are
authorized to analyze.

Honest limit: this is user-mode polling. A process that starts and
exits between two polls is never seen. Shorten --interval to narrow
the blind spot; use a kernel/ETW/EDR sensor if you cannot afford one.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

__version__ = "0.3.1"

BANNER = r"""
       _     _ _          _
 _ __ (_) __| | | ___  __| | __ _  ___ _ __
| '_ \| |/ _` | |/ _ \/ _` |/ _` |/ _ \ '__|
| |_) | | (_| | |  __/ (_| | (_| |  __/ |
| .__/|_|\__,_|_|\___|\__,_|\__, |\___|_|
|_|                         |___/
  process registry for lab analysis
"""

# Two create_time values closer than this are treated as the same
# process instance (float timestamps from the OS are not exact).
CREATE_TIME_EPSILON = 0.01


class PsutilMissing(RuntimeError):
    """Raised when psutil cannot be imported."""


def load_psutil(importer=importlib.import_module):
    """Import psutil or raise PsutilMissing with an actionable message."""
    try:
        return importer("psutil")
    except ImportError as exc:
        raise PsutilMissing(
            "pidledger needs the psutil package, which is not installed.\n"
            "Install it with:  pip install psutil\n"
            "Or install pidledger with its dependencies:\n"
            "  pipx install git+https://github.com/razvanwir/pidledger.git"
        ) from exc


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def hash_file(path, chunk_size: int = 1024 * 1024):
    """SHA-256 hex digest of a file, or None if it cannot be read."""
    if not path:
        return None
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(chunk_size), b""):
                digest.update(chunk)
    except OSError:
        return None
    return digest.hexdigest()


def _hash_cached(path, cache: dict):
    """hash_file with a cache keyed by path+size+mtime, so watch mode
    does not re-hash the same binary on every poll."""
    try:
        stat = Path(path).stat()
        key = (path, stat.st_size, stat.st_mtime_ns)
    except OSError:
        return None
    if key not in cache:
        cache[key] = hash_file(path)
    return cache[key]


def _addr_text(addr) -> str | None:
    """Format a psutil address (namedtuple or tuple) as ip:port."""
    if not addr:
        return None
    ip = getattr(addr, "ip", None)
    port = getattr(addr, "port", None)
    if ip is None and isinstance(addr, (tuple, list)) and len(addr) >= 2:
        ip, port = addr[0], addr[1]
    if ip is None:
        return None
    return f"{ip}:{port}"


def _enum_name(value) -> str | None:
    if value is None:
        return None
    return getattr(value, "name", str(value))


def collect_connections(proc, psutil_module) -> list[dict]:
    """Inet connections for one process; [] when not readable."""
    getter = getattr(proc, "net_connections", None) or getattr(
        proc, "connections", None
    )
    if getter is None:
        return []
    try:
        raw = getter(kind="inet")
    except Exception:  # AccessDenied / NoSuchProcess / ZombieProcess
        return []
    connections = []
    for conn in raw or []:
        connections.append(
            {
                "family": _enum_name(getattr(conn, "family", None)),
                "type": _enum_name(getattr(conn, "type", None)),
                "local": _addr_text(getattr(conn, "laddr", None)),
                "remote": _addr_text(getattr(conn, "raddr", None)),
                "status": getattr(conn, "status", None),
            }
        )
    return connections


def collect_snapshot(
    psutil_module,
    hash_exe: bool = False,
    include_connections: bool = False,
    hash_cache: dict | None = None,
) -> list[dict]:
    """One poll: a list of process records sorted by PID.

    Processes that exit mid-poll or deny access to some fields are
    kept with None values instead of crashing the whole snapshot.
    """
    if hash_cache is None:
        hash_cache = {}
    attrs = [
        "pid",
        "ppid",
        "name",
        "exe",
        "cmdline",
        "create_time",
        "username",
        "status",
    ]
    records = []
    for proc in psutil_module.process_iter(attrs):
        try:
            info = proc.info
        except Exception:  # process vanished between listing and reading
            continue
        if not info or info.get("pid") is None:
            continue
        record = {
            "pid": info.get("pid"),
            "ppid": info.get("ppid"),
            "name": info.get("name"),
            "exe": info.get("exe"),
            "cmdline": list(info.get("cmdline") or []),
            "create_time": info.get("create_time"),
            "username": info.get("username"),
            "status": info.get("status"),
        }
        if hash_exe:
            record["sha256"] = (
                _hash_cached(record["exe"], hash_cache) if record["exe"] else None
            )
        if include_connections:
            record["connections"] = collect_connections(proc, psutil_module)
        records.append(record)
    records.sort(key=lambda r: r["pid"])
    return records


def filter_records(records, pid=None, name_contains=None) -> list[dict]:
    """Keep only records matching the given PID and/or name substring."""
    result = records
    if pid is not None:
        result = [r for r in result if r["pid"] == pid]
    if name_contains:
        needle = name_contains.lower()
        result = [
            r for r in result if needle in (r.get("name") or "").lower()
        ]
    return result


def build_tree(records) -> list[dict]:
    """Nest records under their parent PID.

    Records whose parent is missing from the snapshot (or is
    themselves) become roots. Cycles in corrupt input are broken by
    treating already-placed nodes as roots instead of recursing.
    """
    nodes = {}
    for r in records:  # duplicate PIDs in corrupt input: keep the first
        nodes.setdefault(r["pid"], dict(r, children=[]))
    roots = []
    for node in nodes.values():
        parent = nodes.get(node.get("ppid"))
        if parent is None or parent is node:
            roots.append(node)
        else:
            parent["children"].append(node)
    # Nodes in a parent cycle (A's parent is B, B's parent is A) are
    # unreachable from any root; promote them to roots instead of
    # silently dropping them from the tree.
    reachable = set()
    stack = list(roots)
    while stack:
        node = stack.pop()
        if node["pid"] in reachable:
            continue
        reachable.add(node["pid"])
        stack.extend(node["children"])
    for node in nodes.values():
        if node["pid"] not in reachable:
            roots.append(node)
            stack = [node]
            while stack:
                current = stack.pop()
                if current["pid"] in reachable:
                    continue
                reachable.add(current["pid"])
                stack.extend(current["children"])

    def sort_level(level, seen):
        level.sort(key=lambda n: n["pid"])
        for node in level:
            if node["pid"] in seen:
                node["children"] = []
                continue
            sort_level(node["children"], seen | {node["pid"]})

    sort_level(roots, set())
    return roots


def _cmdline_text(record, limit: int = 120) -> str:
    text = " ".join(record.get("cmdline") or [])
    if len(text) > limit:
        text = text[: limit - 3] + "..."
    return text


def _record_label(record) -> str:
    label = f"{record['pid']} (ppid {record.get('ppid')}) {record.get('name') or '?'}"
    cmdline = _cmdline_text(record)
    if cmdline:
        label += f"  {cmdline}"
    elif record.get("exe"):
        label += f"  {record['exe']}"
    return label


def render_tree(records) -> str:
    """Parent/child tree as indented text."""
    lines = []

    def walk(nodes, depth, seen):
        for node in nodes:
            lines.append("  " * depth + _record_label(node))
            if node["pid"] not in seen:
                walk(node["children"], depth + 1, seen | {node["pid"]})

    walk(build_tree(records), 0, set())
    return "\n".join(lines)


def render_table(records) -> str:
    """Flat snapshot as text, with hash/connections indented per row.

    PID, PPID and STATUS are aligned columns (status width follows the
    longest value present); detail lines line up under NAME. A summary
    line closes the table so a long snapshot still ends with a count.
    """
    if not records:
        return "no processes matched"
    width = max([len("STATUS")] + [len(str(r.get("status") or "-")) for r in records])
    indent = " " * (7 + 1 + 7 + 2 + width + 2)
    lines = [f"{'PID':>7} {'PPID':>7}  {'STATUS':<{width}}  NAME / CMDLINE"]
    for record in records:
        lines.append(
            f"{record['pid']:>7} {record.get('ppid') or 0:>7}  "
            f"{str(record.get('status') or '-'):<{width}}  "
            f"{record.get('name') or '?'}"
        )
        detail = _cmdline_text(record) or record.get("exe")
        if detail:
            lines.append(f"{indent}{detail}")
        if record.get("sha256"):
            lines.append(f"{indent}sha256 {record['sha256']}")
        for conn in record.get("connections") or []:
            remote = conn.get("remote") or "-"
            lines.append(
                f"{indent}{conn.get('type') or '?'} "
                f"{conn.get('local') or '-'} -> {remote} "
                f"{conn.get('status') or ''}".rstrip()
            )
    lines.append(f"{len(records)} process(es)")
    return "\n".join(lines)


def _same_instance(old: dict, new: dict) -> bool | None:
    """True/False when create_time decides identity, None if unknown."""
    old_ct, new_ct = old.get("create_time"), new.get("create_time")
    if old_ct is None or new_ct is None:
        return None
    return abs(old_ct - new_ct) <= CREATE_TIME_EPSILON


def _event(ts, kind, record, details=None) -> dict:
    return {
        "ts": ts,
        "type": kind,
        "pid": record.get("pid"),
        "ppid": record.get("ppid"),
        "name": record.get("name"),
        "exe": record.get("exe"),
        "cmdline": record.get("cmdline") or [],
        "details": details or {},
    }


def diff_snapshots(previous, current, ts: str | None = None) -> list[dict]:
    """Events that turn the previous snapshot into the current one.

    Event types: process_started, process_exited, pid_reused (same
    PID, different create_time - or a different image when create_time
    is unavailable), parent_changed, image_changed (same process
    instance, different exe path). The last three are the migration
    indicators; a reused PID is reported once, not also as a parent
    or image change.
    """
    ts = ts or utc_now_iso()
    prev_by_pid = {r["pid"]: r for r in previous}
    curr_by_pid = {r["pid"]: r for r in current}
    events = []

    for pid in sorted(curr_by_pid.keys() - prev_by_pid.keys()):
        events.append(_event(ts, "process_started", curr_by_pid[pid]))
    for pid in sorted(prev_by_pid.keys() - curr_by_pid.keys()):
        events.append(_event(ts, "process_exited", prev_by_pid[pid]))

    for pid in sorted(prev_by_pid.keys() & curr_by_pid.keys()):
        old, new = prev_by_pid[pid], curr_by_pid[pid]
        same = _same_instance(old, new)
        exe_changed = bool(old.get("exe") and new.get("exe")) and (
            old["exe"] != new["exe"]
        )
        if same is False or (same is None and exe_changed):
            events.append(
                _event(
                    ts,
                    "pid_reused",
                    new,
                    {
                        "old_create_time": old.get("create_time"),
                        "new_create_time": new.get("create_time"),
                        "old_exe": old.get("exe"),
                        "new_exe": new.get("exe"),
                        "old_name": old.get("name"),
                    },
                )
            )
            continue
        if exe_changed:
            events.append(
                _event(
                    ts,
                    "image_changed",
                    new,
                    {"old_exe": old.get("exe"), "new_exe": new.get("exe")},
                )
            )
        if old.get("ppid") != new.get("ppid"):
            events.append(
                _event(
                    ts,
                    "parent_changed",
                    new,
                    {"old_ppid": old.get("ppid"), "new_ppid": new.get("ppid")},
                )
            )
    return events


class Ledger:
    """Stateful differ: first poll is a baseline, later polls diff."""

    def __init__(self):
        self._previous: list[dict] | None = None

    def observe(self, records, ts: str | None = None) -> list[dict]:
        ts = ts or utc_now_iso()
        if self._previous is None:
            self._previous = records
            return [
                {
                    "ts": ts,
                    "type": "baseline",
                    "pid": None,
                    "ppid": None,
                    "name": None,
                    "exe": None,
                    "cmdline": [],
                    "details": {"process_count": len(records)},
                }
            ]
        events = diff_snapshots(self._previous, records, ts=ts)
        self._previous = records
        return events


def write_jsonl(events, handle) -> None:
    """Append events as one JSON object per line (the timeline)."""
    for event in events:
        handle.write(json.dumps(event, ensure_ascii=False) + "\n")
    handle.flush()


# Event types in the order a report lists them; unknown types (from a
# newer pidledger, or a hand-edited timeline) follow alphabetically.
KNOWN_EVENT_TYPES = (
    "baseline",
    "process_started",
    "process_exited",
    "pid_reused",
    "parent_changed",
    "image_changed",
)
# The migration-style indicators, as opposed to plain starts/exits.
INDICATOR_TYPES = ("pid_reused", "parent_changed", "image_changed")


def read_timeline(handle) -> tuple[list[dict], int]:
    """Parse a JSONL timeline into (events, invalid_line_count).

    Blank lines are ignored. A line that is not a JSON object with a
    string "type" counts as invalid and is skipped, so one truncated
    line at the end of a killed watch run does not lose the report.
    """
    events = []
    invalid = 0
    for line in handle:
        line = line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            invalid += 1
            continue
        if not isinstance(event, dict) or not isinstance(
            event.get("type"), str
        ):
            invalid += 1
            continue
        events.append(event)
    return events, invalid


def _parse_ts(value):
    """ISO-8601 timestamp as an aware datetime, or None."""
    if not isinstance(value, str) or not value:
        return None
    text = value[:-1] + "+00:00" if value.endswith(("Z", "z")) else value
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def summarize_timeline(events, invalid_lines: int = 0, top: int = 10) -> dict:
    """Summarize parsed timeline events for the report subcommand.

    Single pass over the events: counts, PIDs, names, the first/last
    timestamps and the baseline size are all collected in one loop, so
    a long timeline is not walked once per statistic and no list of
    every timestamp is built just to take its min/max.
    """
    counts: Counter = Counter()
    pids = set()
    name_counts: Counter = Counter()
    first = last = None  # (parsed, raw) pairs
    baseline_count = None
    for event in events:
        kind = event["type"]
        counts[kind] += 1
        pid = event.get("pid")
        if isinstance(pid, int) and not isinstance(pid, bool):
            pids.add(pid)
        name = event.get("name")
        if isinstance(name, str) and name:
            name_counts[name] += 1
        parsed = _parse_ts(event.get("ts"))
        if parsed is not None:
            stamp = (parsed, event["ts"])
            if first is None or stamp < first:
                first = stamp
            if last is None or stamp > last:
                last = stamp
        if kind == "baseline" and baseline_count is None:
            details = event.get("details")
            if isinstance(details, dict) and isinstance(
                details.get("process_count"), int
            ):
                baseline_count = details["process_count"]

    ordered_types = [t for t in KNOWN_EVENT_TYPES if t in counts]
    ordered_types += sorted(set(counts) - set(KNOWN_EVENT_TYPES))
    top_names = [
        {"name": name, "events": count}
        for name, count in sorted(
            name_counts.items(), key=lambda item: (-item[1], item[0])
        )[:top]
    ]
    if first is not None:
        first_ts, last_ts = first[1], last[1]
        duration = (last[0] - first[0]).total_seconds()
    else:
        first_ts = last_ts = None
        duration = None
    return {
        "total_events": len(events),
        "invalid_lines": invalid_lines,
        "first_ts": first_ts,
        "last_ts": last_ts,
        "duration_seconds": duration,
        "counts_by_type": {t: counts[t] for t in ordered_types},
        "indicator_events": sum(counts[t] for t in INDICATOR_TYPES),
        "baseline_process_count": baseline_count,
        "unique_pids": len(pids),
        "pids": sorted(pids),
        "unique_names": len(name_counts),
        "top_names": top_names,
    }

def render_report(summary) -> str:
    """Timeline summary as plain text."""
    lines = [f"events: {summary['total_events']}"]
    if summary["invalid_lines"]:
        lines.append(
            f"invalid lines skipped: {summary['invalid_lines']}"
        )
    if summary["first_ts"] is not None:
        duration = summary["duration_seconds"]
        span = f"{duration:g}s" if duration is not None else "unknown span"
        lines.append(
            f"interval: {summary['first_ts']} -> "
            f"{summary['last_ts']} ({span})"
        )
    else:
        lines.append("interval: n/a (no parseable timestamps)")
    if summary["baseline_process_count"] is not None:
        lines.append(
            f"baseline processes: {summary['baseline_process_count']}"
        )
    if summary["counts_by_type"]:
        lines.append("events by type:")
        width = max(len(t) for t in summary["counts_by_type"])
        for kind, count in summary["counts_by_type"].items():
            lines.append(f"  {kind:<{width}}  {count}")
    lines.append(f"indicator events: {summary['indicator_events']}")
    lines.append(f"unique pids: {summary['unique_pids']}")
    lines.append(f"unique names: {summary['unique_names']}")
    if summary["top_names"]:
        lines.append("top names by events:")
        for entry in summary["top_names"]:
            lines.append(f"  {entry['events']:>4}  {entry['name']}")
    return "\n".join(lines)


def format_event_text(event) -> str:
    if event["type"] == "baseline":
        return (
            f"{event['ts']} baseline "
            f"processes={event['details'].get('process_count')}"
        )
    line = (
        f"{event['ts']} {event['type']} pid={event['pid']} "
        f"ppid={event.get('ppid')} name={event.get('name') or '?'}"
    )
    if event.get("exe"):
        line += f" exe={event['exe']}"
    details = event.get("details") or {}
    interesting = {
        k: v
        for k, v in details.items()
        if k in ("old_ppid", "new_ppid", "old_exe", "new_exe") and v is not None
    }
    if interesting:
        line += " " + " ".join(f"{k}={v}" for k, v in interesting.items())
    return line


def watch_loop(
    collect_fn,
    interval: float,
    duration: float,
    emit,
    sleep_fn=time.sleep,
    clock=time.monotonic,
) -> int:
    """Poll until duration elapses (duration <= 0 means forever).

    Polls happen at t=0, t=interval, ... while elapsed <= duration,
    so interval=2/duration=4 polls three times. Returns poll count.
    KeyboardInterrupt propagates to the caller.
    """
    ledger = Ledger()
    start = clock()
    polls = 0
    while True:
        records = collect_fn()
        polls += 1
        for event in ledger.observe(records):
            emit(event)
        elapsed = clock() - start
        if duration > 0 and elapsed >= duration:
            return polls
        sleep_fn(interval)
        if duration > 0 and (clock() - start) > duration:
            return polls


def _add_common_options(parser):
    parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="output format (default: text)",
    )
    parser.add_argument(
        "--hash",
        action="store_true",
        help="include the SHA-256 of each executable (slower)",
    )
    parser.add_argument(
        "--connections",
        action="store_true",
        help="include inet connections per PID (may need admin/root)",
    )
    parser.add_argument("--pid", type=int, help="only this PID")
    parser.add_argument(
        "--name", help="only processes whose name contains this text"
    )
    parser.add_argument(
        "--no-banner", action="store_true", help="hide the ASCII banner"
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pidledger",
        description=(
            "Process registry for lab malware analysis: snapshot the "
            "process tree, watch for starts, exits, PID reuse, "
            "parent changes and image changes, or report on a "
            "recorded JSONL timeline."
        ),
    )
    parser.add_argument(
        "--version", action="version", version=f"pidledger {__version__}"
    )
    sub = parser.add_subparsers(dest="command")

    snap = sub.add_parser("snapshot", help="one poll, then exit (default)")
    _add_common_options(snap)
    snap.add_argument(
        "--tree",
        action="store_true",
        help="show the parent/child tree instead of a flat list",
    )

    watch = sub.add_parser("watch", help="poll repeatedly, emit events")
    _add_common_options(watch)
    watch.add_argument(
        "--interval",
        type=float,
        default=2.0,
        help="seconds between polls (default: 2)",
    )
    watch.add_argument(
        "--duration",
        type=float,
        default=0.0,
        help="stop after this many seconds (default: 0 = until Ctrl-C)",
    )
    watch.add_argument(
        "--jsonl",
        metavar="PATH",
        help="append every event to this JSONL timeline file",
    )

    report = sub.add_parser(
        "report", help="summarize a JSONL timeline from watch mode"
    )
    report.add_argument(
        "path",
        metavar="PATH",
        help="timeline file to summarize ('-' reads stdin)",
    )
    report.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="output format (default: text)",
    )
    report.add_argument(
        "--top",
        type=int,
        default=10,
        metavar="N",
        help="how many process names to list (default: 10)",
    )
    report.add_argument(
        "--no-banner", action="store_true", help="hide the ASCII banner"
    )
    return parser


def _maybe_banner(args, out) -> None:
    if (
        args.format == "text"
        and not args.no_banner
        and getattr(out, "isatty", lambda: False)()
    ):
        print(BANNER, file=out)


def main(argv=None, out=None, collect_fn=None, stdin=None) -> int:
    out = out if out is not None else sys.stdout
    argv = list(sys.argv[1:] if argv is None else argv)
    # Bare `pidledger` or `pidledger --tree` means snapshot.
    if not argv or argv[0] not in (
        "snapshot",
        "watch",
        "report",
        "-h",
        "--help",
        "--version",
    ):
        argv = ["snapshot"] + argv
    args = build_parser().parse_args(argv)

    if getattr(args, "interval", 1) is not None and getattr(
        args, "interval", 1
    ) <= 0:
        print("error: --interval must be greater than 0", file=sys.stderr)
        return 2
    if getattr(args, "duration", 0) < 0:
        print("error: --duration cannot be negative", file=sys.stderr)
        return 2
    if getattr(args, "pid", None) is not None and args.pid < 0:
        print("error: --pid cannot be negative", file=sys.stderr)
        return 2

    if args.command == "report":
        # Reading a timeline back needs no psutil and no collector.
        if args.top < 1:
            print("error: --top must be at least 1", file=sys.stderr)
            return 2
        if args.path == "-":
            handle = stdin if stdin is not None else sys.stdin
            events, invalid = read_timeline(handle)
        else:
            try:
                with open(args.path, encoding="utf-8") as handle:
                    events, invalid = read_timeline(handle)
            except OSError as exc:
                print(
                    f"error: cannot read {args.path}: "
                    f"{exc.strerror or exc}",
                    file=sys.stderr,
                )
                return 2
        summary = summarize_timeline(events, invalid, top=args.top)
        _maybe_banner(args, out)
        if args.format == "json":
            print(json.dumps(summary, indent=2, ensure_ascii=False), file=out)
        else:
            print(render_report(summary), file=out)
        return 0

    hash_cache: dict = {}
    if collect_fn is None:
        try:
            psutil_module = load_psutil()
        except PsutilMissing as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

        def collect_fn():  # noqa: F811 - real collector
            records = collect_snapshot(
                psutil_module,
                hash_exe=args.hash,
                include_connections=args.connections,
                hash_cache=hash_cache,
            )
            return filter_records(records, pid=args.pid, name_contains=args.name)

    _maybe_banner(args, out)

    if args.command == "watch":
        jsonl_handle = None
        if args.jsonl:
            try:
                jsonl_handle = open(args.jsonl, "a", encoding="utf-8")
            except OSError as exc:
                print(
                    f"error: cannot open {args.jsonl} for append: "
                    f"{exc.strerror or exc}",
                    file=sys.stderr,
                )
                return 2

        def emit(event):
            if jsonl_handle is not None:
                write_jsonl([event], jsonl_handle)
            if args.format == "json":
                print(json.dumps(event, ensure_ascii=False), file=out)
            else:
                print(format_event_text(event), file=out)
            out.flush()

        try:
            watch_loop(collect_fn, args.interval, args.duration, emit)
        except KeyboardInterrupt:
            print("stopped", file=sys.stderr)
            return 130
        finally:
            if jsonl_handle is not None:
                jsonl_handle.close()
        return 0

    records = collect_fn()
    if args.format == "json":
        payload = {"timestamp": utc_now_iso(), "count": len(records)}
        if args.tree:
            payload["tree"] = build_tree(records)
        else:
            payload["processes"] = records
        print(json.dumps(payload, indent=2, ensure_ascii=False), file=out)
    elif args.tree:
        print(render_tree(records) or "no processes matched", file=out)
    else:
        print(render_table(records), file=out)
    return 0


def run() -> None:
    sys.exit(main())


if __name__ == "__main__":
    run()
