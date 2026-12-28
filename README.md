```
       _     _ _          _
 _ __ (_) __| | | ___  __| | __ _  ___ _ __
| '_ \| |/ _` | |/ _ \/ _` |/ _` |/ _ \ '__|
| |_) | | (_| | |  __/ (_| | (_| |  __/ |
| .__/|_|\__,_|_|\___|\__,_|\__, |\___|_|
|_|                         |___/
```

# pidledger

> Process registry for malware analysis in your own lab: what ran,
> who spawned it, and what changed between polls.

pidledger polls running processes (via [psutil](https://github.com/giampaolo/psutil))
and keeps a ledger of events: processes started and exited, a PID
reused by a different process, a parent PID that changed, or an image
path that changed under the same PID. The last three are the kind of
migration-style indicators you want flagged while a sample detonates -
they are signals to investigate, not proof of anything by themselves.

Works on Windows and Linux. Defensive use only: run it on machines
and samples you own or are authorized to analyze.

## Install

```bash
pipx install git+https://github.com/razvanwir/pidledger.git
pidledger --tree
```

Or from a clone:

```bash
git clone https://github.com/razvanwir/pidledger.git
cd pidledger
pip install psutil
python3 pidledger.py --tree   # on Windows: py pidledger.py --tree
```

psutil is the only dependency. If it is missing, pidledger exits with
a message telling you how to install it instead of a traceback.

## Usage

```bash
pidledger                          # one snapshot, flat list
pidledger --tree                   # one snapshot, parent/child tree
pidledger snapshot --format json   # machine-readable snapshot
pidledger snapshot --hash          # include SHA-256 of each executable
pidledger snapshot --connections   # include inet connections per PID
pidledger snapshot --pid 4242      # one process
pidledger snapshot --name sample   # name contains "sample"

pidledger watch                    # poll every 2s until Ctrl-C
pidledger watch --interval 0.5 --duration 120 --jsonl timeline.jsonl
pidledger watch --name sample --format json   # one event per line

pidledger report timeline.jsonl    # summarize a recorded timeline
pidledger report timeline.jsonl --format json --top 5
pidledger watch --format json | pidledger report -   # or via stdin
```

The flat snapshot lines PID, PPID and STATUS up in aligned columns
(detail lines — command line, hash, connections — sit under NAME) and
ends with a `N process(es)` summary line.

Filters (`--pid`, `--name`) also apply in watch mode, so you can
track one sample's process family without the rest of the system
noise. `--hash` and `--connections` work in both modes; hashes are
cached per file (path + size + mtime), so watch mode does not
re-hash the same binary on every poll.

### Example: snapshot tree

```
$ pidledger --tree
1 (ppid 0) init  /sbin/init
  812 (ppid 1) sshd  /usr/sbin/sshd -D
    1204 (ppid 812) bash  -bash
      1310 (ppid 1204) python3  python3 /opt/lab/sample.py
        1311 (ppid 1310) curl  curl https://lab.example/payload
```

### Example: watch a detonation

```
$ pidledger watch --interval 1 --duration 60 --jsonl timeline.jsonl
2026-12-22T12:00:00+00:00 baseline processes=143
2026-12-22T12:00:03+00:00 process_started pid=1310 ppid=1204 name=sample.exe exe=C:\lab\sample.exe
2026-12-22T12:00:05+00:00 process_started pid=1312 ppid=1310 name=rundll32.exe exe=C:\Windows\System32\rundll32.exe
2026-12-22T12:00:09+00:00 parent_changed pid=1312 ppid=900 name=rundll32.exe exe=C:\Windows\System32\rundll32.exe old_ppid=1310 new_ppid=900
2026-12-22T12:00:14+00:00 process_exited pid=1310 ppid=1204 name=sample.exe exe=C:\lab\sample.exe
```

The first poll is a `baseline` event (what was already running);
everything after that is a change. The same events land in
`timeline.jsonl`, one JSON object per line, ready for `jq` or a
notebook:

```bash
jq 'select(.type != "baseline")' timeline.jsonl
```

### Example: report on a timeline

After the run, `report` summarizes the JSONL file - event counts,
the recorded interval, how many distinct PIDs and process names
showed up, and which names produced the most events. It only reads
the file, so it works on a machine without psutil, and a truncated
last line (watch killed mid-write) is counted and skipped instead
of failing the whole report.

```
$ pidledger report timeline.jsonl
events: 5
interval: 2026-12-22T12:00:00+00:00 -> 2026-12-22T12:00:14+00:00 (14s)
baseline processes: 143
events by type:
  baseline         1
  process_started  2
  process_exited   1
  parent_changed   1
indicator events: 1
unique pids: 2
unique names: 2
top names by events:
     2  rundll32.exe
     2  sample.exe
```

`--format json` gives the same summary as one JSON object
(including the sorted list of unique PIDs) for scripts and
notebooks; `--top N` controls how many names are listed.

## Events

| Type | Meaning |
|------|---------|
| `baseline` | First poll; `details.process_count` is what was already running |
| `process_started` | PID appeared since the last poll |
| `process_exited` | PID disappeared since the last poll |
| `pid_reused` | Same PID, different `create_time` (or different image when `create_time` is unavailable) - the old process died and the OS handed the PID to a new one between polls |
| `parent_changed` | Same process instance, different PPID - e.g. the parent exited and it got reparented, or something moved it |
| `image_changed` | Same process instance, different executable path |

A reused PID is reported once as `pid_reused`, not also as a parent
or image change, so the timeline stays readable.

## Limits, honestly

- **Polling misses short-lived processes.** This is user-mode
  polling: a process that starts and exits between two polls is
  never seen, and a PID reused inside one interval can hide the
  process that held it in between. Shorten `--interval` to narrow
  the blind spot. If you cannot afford one, you need a kernel,
  ETW or EDR sensor - pidledger is the quick lab tool, not that.
- **Permissions matter.** Without admin/root you may not see other
  users' command lines, executable paths or connections. Those
  fields come back empty instead of crashing the snapshot.
- **Command lines can contain secrets.** The JSONL timeline records
  full command lines. Treat it like a log file with credentials in
  it: keep it in the lab, do not commit it.
- Indicators are not verdicts. Parents change and PIDs get reused
  on healthy systems too; pidledger just makes sure you notice.

## Known issues

- With `--pid`/`--name`, `--tree` shows matching processes whose
  parent was filtered out as roots. That is the filter talking, not
  proof the parent does not exist.
- A parent cycle in corrupt input (A's parent is B and B's parent is
  A) is broken by showing the cycle members as roots, so no process
  silently disappears from the tree.

## Development

```bash
pip install psutil
python3 -m unittest discover -s tests -v
```

The core logic (tree building, diffing, the ledger) is tested
without psutil; the collector is tested against a fake psutil
module, so the suite runs anywhere.

## License

MIT - see [LICENSE](LICENSE).
