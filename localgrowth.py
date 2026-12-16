#!/usr/bin/env python3
"""LocalGrowth: see where a folder grew between two read-only scans."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import errno
from html import escape
import json
import os
from pathlib import Path
import stat
import sys
import time
import unicodedata

VERSION = "0.1.0"
SCHEMA = "localgrowth/1"
MAX_ENTRIES = 5_000_000
MAX_BUCKETS = 30_000
MAX_BYTES = 16 * 1024 * 1024
MAX_WALK_DEPTH = 128
MAX_NUMBER = 2**80
MAX_DEPTH = 8
STAMP = "%Y-%m-%dT%H:%M:%SZ"
SKIPS = ("link", "other_device", "repeat_directory", "special", "offline", "unreadable", "vanished", "changed")
STOPS = ("entry limit", "time limit", "folder limit", "tree depth limit")
OFFLINE_ATTRS = 0x1000 | 0x40000 | 0x400000
USE_DIR_FD = (
    os.name == "posix" and os.scandir in os.supports_fd
    and os.open in os.supports_dir_fd and hasattr(os, "O_NOFOLLOW")
)


class Problem(Exception):
    """A user-facing message that never includes a scanned file name."""


def integer(n, maximum=MAX_NUMBER):
    return type(n) is int and 0 <= n <= maximum


def ordinary_chars(value):
    return all(unicodedata.category(c) not in ("Cc", "Cf", "Cs", "Zl", "Zp") for c in value)


def label_ok(value):
    return isinstance(value, str) and 1 <= len(value) <= 60 and value.strip() == value and ordinary_chars(value)


def visible(value):
    """Make terminal escapes, bidi overrides and invalid filename bytes visible."""
    return "".join(c if ordinary_chars(c) else f"\\u{{{ord(c):04x}}}" for c in value)


def is_link(st):
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & 0x400)


def is_offline(st):
    return bool(getattr(st, "st_file_attributes", 0) & OFFLINE_ATTRS)


def file_bytes(st):
    blocks = getattr(st, "st_blocks", None)
    return st.st_size, blocks * 512 if integer(blocks) else None


def identity(st):
    return (st.st_dev, st.st_ino) if st.st_ino else None


class DirectoryChanged(Exception):
    """A directory was replaced or its entries changed during traversal."""


@contextmanager
def open_dir(path, expected, *, parent=None):
    """Open a directory, rejecting symlink/reparse replacements before traversal."""
    if USE_DIR_FD:
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        fd = os.open(path, flags, dir_fd=parent)
        try:
            actual = os.fstat(fd)
            if identity(expected) != identity(actual):
                raise DirectoryChanged()
            with os.scandir(fd) as entries:
                yield fd, entries
            if os.fstat(fd).st_mtime_ns != actual.st_mtime_ns:
                raise DirectoryChanged()
        finally:
            os.close(fd)
    else:
        # Windows has no scandir(dirfd). Recheck before traversal, but do not
        # run this fallback in a tree other processes can maliciously swap.
        actual = os.lstat(path)
        if is_link(actual) or is_offline(actual) or not stat.S_ISDIR(actual.st_mode):
            raise DirectoryChanged()
        if identity(expected) != identity(actual):
            raise DirectoryChanged()
        with os.scandir(path) as entries:
            yield None, entries
        final = os.lstat(path)
        if is_link(final) or identity(final) != identity(actual) or final.st_mtime_ns != actual.st_mtime_ns:
            raise DirectoryChanged()


class Scanner:
    def __init__(self, root, depth, max_entries, max_seconds):
        self.root = root
        self.depth = depth
        self.max_entries = max_entries
        self.deadline = time.monotonic() + max_seconds
        self.visited = 0
        self.skips = dict.fromkeys(SKIPS, 0)
        self.stopped = None
        self.groups = {}
        self.seen_dirs = set()
        self.root_device = None

    def error(self, exc):
        name = "vanished" if isinstance(exc, FileNotFoundError) or exc.errno == errno.ESTALE else "unreadable"
        self.skips[name] += 1

    def tick(self):
        if self.visited >= self.max_entries:
            self.stopped = "entry limit"
        elif time.monotonic() >= self.deadline:
            self.stopped = "time limit"
        return self.stopped is None

    def walk(self, path, expected, parents=(), level=0, parent_fd=None):
        try:
            with open_dir(path, expected, parent=parent_fd) as (fd, entries):
                for entry in entries:
                    if self.stopped or not self.tick():
                        return
                    self.visited += 1
                    try:
                        # DirEntry.stat on Windows may report zeroed dev/inode/nlink.
                        info = entry.stat(follow_symlinks=False) if os.name == "posix" else os.lstat(entry.path)
                    except OSError as exc:
                        self.error(exc)
                        continue
                    if is_link(info):
                        self.skips["link"] += 1
                    elif is_offline(info):
                        self.skips["offline"] += 1
                    elif self.root_device and info.st_dev and info.st_dev != self.root_device:
                        self.skips["other_device"] += 1
                    elif stat.S_ISDIR(info.st_mode):
                        node = identity(info)
                        if node is not None and node in self.seen_dirs:
                            self.skips["repeat_directory"] += 1
                            continue
                        if level >= MAX_WALK_DEPTH:
                            self.stopped = "tree depth limit"
                            return
                        if node is not None:
                            self.seen_dirs.add(node)
                        child = entry.name if fd is not None else entry.path
                        branch = parents + (entry.name,) if len(parents) < self.depth else parents
                        self.walk(child, info, branch, level + 1, fd)
                        if self.stopped:
                            return
                    elif stat.S_ISREG(info.st_mode):
                        if parents not in self.groups:
                            if len(self.groups) == MAX_BUCKETS:
                                self.stopped = "folder limit"
                                return
                            self.groups[parents] = dict(files=0, logical=0, allocated=0, hardlinks=0)
                        row = self.groups[parents]
                        size, allocated = file_bytes(info)
                        row["files"] += 1
                        row["logical"] += size
                        if allocated is None or row["allocated"] is None:
                            row["allocated"] = None
                        else:
                            row["allocated"] += allocated
                        row["hardlinks"] += int(info.st_nlink > 1)
                    else:
                        self.skips["special"] += 1
        except DirectoryChanged:
            self.skips["changed"] += 1
        except OSError as exc:
            self.error(exc)

    def snapshot(self, label, root_stat):
        self.root_device = root_stat.st_dev
        root_id = identity(root_stat)
        if root_id is not None:
            self.seen_dirs.add(root_id)
        self.walk(self.root, root_stat)
        return {
            "schema": SCHEMA, "captured_utc": datetime.now(timezone.utc).strftime(STAMP),
            "label": label, "depth": self.depth, "entries": self.visited,
            "skips": self.skips, "stopped": self.stopped,
            "buckets": [{"path": list(path), **row} for path, row in sorted(self.groups.items())],
        }


def complete(snapshot):
    return snapshot["stopped"] is None and not any(
        snapshot["skips"][key] for key in ("unreadable", "vanished", "changed")
    )


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise Problem("Snapshot has duplicate fields.")
    return obj


def validate(obj):
    expected = {"schema", "captured_utc", "label", "depth", "entries", "skips", "stopped", "buckets"}
    if not isinstance(obj, dict) or set(obj) != expected or obj["schema"] != SCHEMA:
        raise Problem("Unsupported or invalid snapshot format.")
    if not label_ok(obj["label"]):
        raise Problem("Use a label of 1–60 visible characters, without leading or trailing spaces.")
    try:
        date = datetime.strptime(obj["captured_utc"], STAMP)
        if date.strftime(STAMP) != obj["captured_utc"]:
            raise ValueError
    except (ValueError, TypeError):
        raise Problem("Bad snapshot timestamp.") from None
    depth = obj["depth"]
    if not integer(depth, MAX_DEPTH) or depth == 0 or not integer(obj["entries"], MAX_ENTRIES):
        raise Problem("Invalid snapshot depth or entry count.")
    counts = obj["skips"]
    if (not isinstance(counts, dict) or set(counts) != set(SKIPS)
            or not all(integer(n, MAX_ENTRIES) for n in counts.values())):
        raise Problem("Invalid snapshot skip counts.")
    if obj["stopped"] is not None and obj["stopped"] not in STOPS:
        raise Problem("Invalid scan stop reason.")
    rows = obj["buckets"]
    if not isinstance(rows, list) or len(rows) > MAX_BUCKETS:
        raise Problem("Invalid snapshot folder count.")
    seen = set()
    file_count = 0
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"path", "files", "logical", "allocated", "hardlinks"}:
            raise Problem("Invalid snapshot folder data.")
        path = row["path"]
        if not isinstance(path, list) or len(path) > depth or not all(
            isinstance(p, str) and 0 < len(p) <= 4096 and p not in (".", "..") and "/" not in p and "\x00" not in p
            for p in path
        ):
            raise Problem("Invalid relative folder in snapshot.")
        key = tuple(path)
        if key in seen:
            raise Problem("Duplicate folder in snapshot.")
        seen.add(key)
        if (not integer(row["files"], MAX_ENTRIES) or row["files"] == 0
                or not integer(row["logical"])
                or (row["allocated"] is not None and not integer(row["allocated"]))
                or not integer(row["hardlinks"], row["files"])):
            raise Problem("Invalid snapshot file counts or sizes.")
        file_count += row["files"]
    if file_count > obj["entries"]:
        raise Problem("Snapshot file counts exceed scan entries.")
    return obj


def read(path):
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        raise Problem("Snapshot not found.") from None
    if not stat.S_ISREG(info.st_mode) or is_link(info):
        raise Problem("Snapshot not found or not a regular file.")
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as file:
        actual = os.fstat(file.fileno())
        if not stat.S_ISREG(actual.st_mode) or identity(info) != identity(actual):
            raise Problem("Snapshot changed before being read.")
        if actual.st_size > MAX_BYTES:
            raise Problem("Snapshot exceeds 16 MiB.")
        data = file.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise Problem("Snapshot exceeds 16 MiB.")
    try:
        return validate(json.loads(data.decode("utf-8-sig"), object_pairs_hook=unique))
    except (ValueError, RecursionError):
        raise Problem("Invalid snapshot JSON.") from None


def write(path, data):
    if len(data) > MAX_BYTES:
        raise Problem("Output would exceed 16 MiB. Scan a smaller directory or reduce --depth.")
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    except FileExistsError:
        raise Problem("Output already exists; it was not overwritten.") from None
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def snapshot(args):
    if not label_ok(args.label):
        raise Problem("Use a label of 1–60 visible characters, without leading or trailing spaces.")
    root = args.root.expanduser()
    if os.name == "nt" and str(root).startswith("\\\\"):
        raise Problem("Choose a local Windows path, not a UNC path or device namespace.")
    root_stat = os.lstat(root)
    if is_link(root_stat) or is_offline(root_stat) or not stat.S_ISDIR(root_stat.st_mode):
        raise Problem("Root must be an ordinary directory, not a link or offline directory.")
    if args.out.resolve().is_relative_to(root.resolve()):
        raise Problem("Save the snapshot outside the scanned directory.")
    if args.out.exists() or args.out.is_symlink():
        raise Problem("Output already exists; it was not overwritten.")
    result = validate(Scanner(root, args.depth, args.max_entries, args.max_seconds).snapshot(args.label, root_stat))
    data = (json.dumps(result, ensure_ascii=True, separators=(",", ":")) + "\n").encode()
    write(args.out, data)
    return result


def bytestr(value, signed=False):
    sign = "-" if value < 0 else ("+" if signed and value > 0 else "")
    size = float(abs(value))
    for unit in ("B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB", "ZiB", "YiB"):
        if size < 1024 or unit == "YiB":
            number = f"{size:,.0f}" if unit == "B" else f"{size:,.1f}"
            return f"{sign}{number} {unit}"
        size /= 1024
    raise AssertionError("No matching unit")


def row_name(path, depth):
    if not path:
        return "[files directly in root]"
    joined = "/".join(visible(part) for part in path)
    return joined + ("/…" if len(path) == depth else "/ [direct files]")


def compare(old, new, metric, top, share):
    if not complete(old) or not complete(new):
        raise Problem("Incomplete snapshot. Run inspect for details. Create a new complete baseline if needed.")
    if old["label"] != new["label"] or old["depth"] != new["depth"]:
        raise Problem("Snapshots must use the same root label and --depth.")
    if old["captured_utc"] > new["captured_utc"]:
        raise Problem("Pass the older snapshot first. Check the capture times.")
    everything = old["buckets"] + new["buckets"]
    if metric == "allocated" and (not everything or any(r["allocated"] is None for r in everything)):
        raise Problem("Allocated bytes unavailable for this comparison. Use --metric logical.")
    sizes = [
        {tuple(row["path"]): row[metric] for row in snapshot_["buckets"]}
        for snapshot_ in (old, new)
    ]
    changed = [(path, sizes[0].get(path, 0), sizes[1].get(path, 0)) for path in sizes[0].keys() | sizes[1].keys()]
    up = sorted((r for r in changed if r[2] > r[1]), key=lambda r: (r[1] - r[2], r[0]))
    down = sorted((r for r in changed if r[1] > r[2]), key=lambda r: (r[2] - r[1], r[0]))
    largest_up = up[:top]
    largest_down = down[:top]

    def rows(items, kind):
        return [
            {"area": f"{kind} area {i}" if share else row_name(path, old["depth"]),
             "before": a, "after": b, "change": b - a}
            for i, (path, a, b) in enumerate(items, 1)
        ]

    report = {
        "metric": metric, "anonymous": share, "before": sum(sizes[0].values()), "after": sum(sizes[1].values()),
        "growth": sum(b - a for _, a, b in up), "decrease": sum(a - b for _, a, b in down),
        "growing_areas": len(up), "shrinking_areas": len(down),
        "top_growth": rows(largest_up, "Growing"),
        "top_decrease": rows(largest_down, "Shrinking"),
        "excluded_entries": {"before": sum(old["skips"].values()), "after": sum(new["skips"].values())},
        "hardlink_entries": {"before": sum(r["hardlinks"] for r in old["buckets"]),
                             "after": sum(r["hardlinks"] for r in new["buckets"])},
    }
    report["net"] = report["after"] - report["before"]
    if not share:
        report.update(label=new["label"], before_utc=old["captured_utc"], after_utc=new["captured_utc"])
    return report


def descriptions(report):
    title = "LocalGrowth · anonymous report" if report["anonymous"] else f"LocalGrowth · {report['label']}"
    metric = "Logical file sizes" if report["metric"] == "logical" else "Reported allocated file blocks"
    period = "" if report["anonymous"] else f"{report['before_utc']} to {report['after_utc']}"
    notes = [
        "Folder moves can appear as both growth and shrinkage. These are not free-space measurements.",
        "Sizes count each file path; hard links and shared blocks can be counted more than once.",
        "Links, mount crossings detected by device ID, special files and offline entries are excluded.",
    ]
    if report["anonymous"]:
        notes.append("Folder names, labels and capture times are omitted. Review the numeric data before sharing.")
    return title, metric, period, notes


def count_areas(n):
    return f"{n} {'area' if n == 1 else 'areas'}"


def render_text(report):
    title, metric, period, notes = descriptions(report)
    lines = [title, metric]
    if period:
        lines.append(period)
    lines.extend([
        "", f"Before: {bytestr(report['before'])}   After: {bytestr(report['after'])}   Net: {bytestr(report['net'], True)}",
        f"Growth: {bytestr(report['growth'], True)} in {count_areas(report['growing_areas'])}",
        f"Decrease: {bytestr(-report['decrease'], True)} in {count_areas(report['shrinking_areas'])}",
    ])
    for title, key in (("Largest growth", "top_growth"), ("Largest decreases", "top_decrease")):
        lines.extend(("", title))
        lines.extend(f"  {bytestr(row['change'], True):>13}  {row['area']}" for row in report[key])
        if not report[key]:
            lines.append("  None")
    if any(report["excluded_entries"].values()):
        x = report["excluded_entries"]
        lines.extend(("", f"Excluded entries: {x['before']} before, {x['after']} after."))
    return "\n".join([*lines, "", *notes])


STYLE = """<style>
:root{color-scheme:dark;--bg:#111827;--card:#182336;--line:#334155;--txt:#e6edf7;--muted:#a7bad4;--up:#fdaa9f;--down:#8ce1bb;--ink:#9bbdfe}
*{box-sizing:border-box}
body{margin:auto;max-width:73rem;padding:3rem 1.5rem 5rem;background:var(--bg);color:var(--txt);font:16px system-ui,sans-serif}
header{margin-bottom:1.65rem}.eyebrow{color:var(--ink);font:700 .76rem monospace;letter-spacing:.15em;text-transform:uppercase}
h1{font-size:clamp(2rem,5vw,3.6rem);line-height:1.07;letter-spacing:-.035em;margin:.6rem 0;overflow-wrap:anywhere}
h2{font-size:1.2rem;margin-top:0}p{line-height:1.5}.muted,th,footer{color:var(--muted)}
.totals{display:grid;grid-template-columns:repeat(auto-fit,minmax(11rem,1fr));gap:.8rem;margin:1.4rem 0}
article,section{padding:1.2rem;background:var(--card);border:1px solid var(--line);border-radius:1rem}
article span,article strong{display:block}article strong{font-size:1.6rem;margin-top:.25rem;font-variant-numeric:tabular-nums}
.up{color:var(--up)}.down{color:var(--down)}.flat{color:var(--txt)}
.panels{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,29rem),1fr));gap:.8rem;margin-top:.8rem}
table{width:100%;border-collapse:collapse;text-align:left;table-layout:fixed}td,th{padding:.6rem .3rem;vertical-align:top;border-top:1px solid var(--line)}
th:last-child,td:last-child{width:9rem;text-align:right;font-variant-numeric:tabular-nums}
td:first-child{overflow-wrap:anywhere;white-space:pre-wrap}.bar{display:block;border-radius:1rem;background:currentColor;min-width:3px;height:4px;margin-top:5px}
footer{margin-top:1.7rem;font-size:.88rem}footer ul{padding-left:1.1rem;line-height:1.55}
@media print{:root{color-scheme:light;--bg:white;--card:white;--line:#a5a5a5;--txt:#101820;--muted:#334155;--up:#941d12;--down:#146c3f;--ink:#144783}body{padding:0}article,section{break-inside:avoid}}
</style>"""


def render_html(report):
    title, metric, period, notes = descriptions(report)

    def panel(heading, group, count, style):
        rows = report[group]
        if not rows:
            body = '<p class="muted">No measured changes.</p>'
        else:
            max_size = max(abs(row["change"]) for row in rows)
            body = '<table><thead><tr><th scope="col">Area</th><th scope="col">Delta</th></tr></thead><tbody>'
            for row in rows:
                number = bytestr(row["change"], True)
                bar = 100 * abs(row["change"]) // max_size
                name = escape(row["area"])
                body += (
                    f'<tr><td>{name}<span class="bar {style}" style="width:{bar}%" aria-hidden="true"></span></td>'
                    f'<td class="{style}">{number}</td></tr>'
                )
            body += "</tbody></table>"
        return f'<section><h2>{heading} <span class="muted">({report[count]})</span></h2>{body}</section>'

    netstyle = "up" if report["net"] > 0 else ("down" if report["net"] < 0 else "flat")
    cards = (
        ("Before", report["before"], "flat", False), ("After", report["after"], "flat", False),
        ("Net change", report["net"], netstyle, True),
        ("Growth", report["growth"], "up", True), ("Decrease", -report["decrease"], "down", True),
    )
    totals = "".join(
        f'<article><span class="muted">{key}</span><strong class="{cls}">{bytestr(num, signed)}</strong></article>'
        for key, num, cls, signed in cards
    )
    exclusions = report["excluded_entries"]
    limitations = "".join(f"<li>{escape(note)}</li>" for note in notes)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>{escape(title)}</title>{STYLE}</head>
<body><header><div class="eyebrow">Storage changes · local report</div><h1>{escape(title)}</h1>
<p class="muted">{escape(metric)}{f' · {escape(period)}' if period else ''}</p></header>
<main><div class="totals">{totals}</div><div class="panels">
{panel('Largest growth', 'top_growth', 'growing_areas', 'up')}
{panel('Largest decreases', 'top_decrease', 'shrinking_areas', 'down')}
</div></main><footer><p>Excluded entries: {exclusions['before']} before, {exclusions['after']} after.</p>
<ul>{limitations}</ul></footer></body></html>"""


def markdown(value):
    text = escape(value).replace("\\", "\\\\")
    escaped = "".join("\\" + c if c in r"[]()|`*_" else c for c in text)
    # Avoid GFM bare-URL autolinks inside tables.
    return escaped.replace(":", "&#58;").replace("@", "&#64;").replace(".", "&#46;")


def render_markdown(report):
    title, metric, period, notes = descriptions(report)
    lines = [f"# {markdown(title)}", "", metric]
    if period:
        lines.extend(("", period))
    lines.extend(("", f"**Before:** {bytestr(report['before'])} · **After:** {bytestr(report['after'])} · "
                  f"**Net:** {bytestr(report['net'], True)}"))
    for title, key, count, total in (
        ("Largest growth", "top_growth", "growing_areas", report["growth"]),
        ("Largest decreases", "top_decrease", "shrinking_areas", -report["decrease"]),
    ):
        lines.extend(("", f"## {title} ({count_areas(report[count])}, {bytestr(total, True)})", ""))
        if not report[key]:
            lines.append("No measured changes.")
        else:
            lines.extend(("| Area | Before | After | Change |", "| --- | ---: | ---: | ---: |"))
            for row in report[key]:
                lines.append(f"| {markdown(row['area'])} | {bytestr(row['before'])} | "
                             f"{bytestr(row['after'])} | {bytestr(row['change'], True)} |")
    excluded = report["excluded_entries"]
    lines.extend(("", f"Excluded entries: {excluded['before']} before, {excluded['after']} after.", ""))
    lines.extend(f"- {note}" for note in notes)
    return "\n".join(lines)


def render_snapshot(s):
    total = sum(row["logical"] for row in s["buckets"])
    files = sum(row["files"] for row in s["buckets"])
    file_count = f"{files:,} {'file' if files == 1 else 'files'}"
    entries = s["entries"]
    entry_count = f"{entries:,} {'entry' if entries == 1 else 'entries'}"
    lines = [
        "COMPLETE" if complete(s) else "PARTIAL; cannot be used for comparison",
        f"Observed: {bytestr(total)} logical across {file_count}; {entry_count} inspected.",
    ]
    reasons = [f"{k.replace('_', ' ')}: {v:,}" for k, v in s["skips"].items() if v]
    if reasons:
        lines.append("Skipped: " + ", ".join(reasons) + ".")
    if s["stopped"]:
        lines.append("Stopped after reaching the " + s["stopped"] + ".")
    if s["buckets"] and all(row["allocated"] is not None for row in s["buckets"]):
        lines.append("Reported allocated file blocks: " + bytestr(sum(row["allocated"] for row in s["buckets"])) + ".")
    return "\n".join(lines)


def demo():
    mib = 1024**2
    buckets = [
        (("tool-cache", "sessions"), 16, 183, 68, 2511),
        (("project", "dependencies"), 91, 620, 23, 194),
        (("media", "exports"), 6, 1250, 7, 1564),
        (("tool-cache", "thumbnails"), 6, 96, 6, 132),
        (("media", "temporary"), 14, 380, 0, 0),
        ((), 4, 9, 4, 9),
    ]
    snapshots = []
    for n in (1, 2):
        rows = []
        for path, n1, before, n2, after in buckets:
            files = n1 if n == 1 else n2
            if files:
                rows.append({"path": list(path), "files": files, "logical": (before if n == 1 else after) * mib,
                             "allocated": None, "hardlinks": 0})
        snapshots.append({
            "schema": SCHEMA, "label": "synthetic project", "depth": 2,
            "captured_utc": f"2026-01-0{n}T10:00:00Z", "stopped": None,
            "entries": sum(row["files"] for row in rows) + 6, "skips": dict.fromkeys(SKIPS, 0),
            "buckets": rows,
        })
    return tuple(snapshots)


def bounded(low, high):
    def parse(raw):
        try:
            value = int(raw)
        except ValueError:
            value = low - 1
        if not low <= value <= high:
            raise argparse.ArgumentTypeError(f"expected {low}–{high}")
        return value
    return parse


class Parser(argparse.ArgumentParser):
    def error(self, message):
        if not message.startswith("the following arguments are required:"):
            message = "Invalid or out-of-range arguments"
        self.exit(2, f"{message}. Run {self.prog} --help for usage.\n")


def parser():
    result = Parser(prog="localgrowth", description=__doc__, allow_abbrev=False)
    result.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    sub = result.add_subparsers(dest="command", required=True)
    snap = sub.add_parser("snapshot", help="scan only the selected directory and save JSON", allow_abbrev=False)
    snap.add_argument("root", type=Path, help="explicit directory; no default")
    snap.add_argument("--label", required=True, help="short label; use the same one for both snapshots")
    snap.add_argument("--out", required=True, type=Path, help="new JSON file outside of root")
    snap.add_argument("--depth", type=bounded(1, MAX_DEPTH), default=2, help="folder detail, 1–8 (default: 2)")
    snap.add_argument("--max-entries", type=bounded(1, MAX_ENTRIES), default=250_000,
                      help="entry budget, 1–5,000,000 (default: 250,000)")
    snap.add_argument("--max-seconds", type=bounded(1, 3600), default=30,
                      help="approximate time budget, 1–3600 (default: 30)")
    inspect = sub.add_parser("inspect", help="show snapshot completeness and totals", allow_abbrev=False)
    inspect.add_argument("snapshot", type=Path)
    diff = sub.add_parser("diff", help="compare two snapshots in old-to-new order", allow_abbrev=False)
    diff.add_argument("before", type=Path)
    diff.add_argument("after", type=Path)
    diff.add_argument("--metric", choices=("logical", "allocated"), default="logical",
                      help="use logical bytes or compare reported blocks only when known")
    example = sub.add_parser("demo", help="report on synthetic data without scanning", allow_abbrev=False)
    for command in (diff, example):
        command.add_argument("--top", type=bounded(1, 100), default=10,
                             help="maximum rows per direction, 1–100 (default: 10)")
        command.add_argument("--share", action="store_true", help="omit paths, labels and capture times")
        command.add_argument("--format", choices=("text", "markdown", "html", "json"), default="text")
        command.add_argument("--out", type=Path, help="write report to a new file instead of stdout")
    return result


def entrypoint():
    try:
        if not sys.stdout.isatty() and hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8")
        args = parser().parse_args()
        if args.command in ("snapshot", "inspect"):
            state = snapshot(args) if args.command == "snapshot" else read(args.snapshot)
            print(render_snapshot(state))
            return 0 if complete(state) else 3
        if args.command == "demo":
            old, new = demo()
            metric = "logical"
        else:
            old, new = read(args.before), read(args.after)
            metric = args.metric
        report = compare(old, new, metric, args.top, args.share)
        render = {
            "text": render_text, "markdown": render_markdown, "html": render_html,
            "json": lambda obj: json.dumps(obj, ensure_ascii=False, indent=2),
        }
        content = render[args.format](report)
        if args.out:
            write(args.out, (content + "\n").encode("utf-8"))
        else:
            print(content)
        return 0
    except Problem as exc:
        print(f"localgrowth: {exc}", file=sys.stderr)
    except OSError:
        print("localgrowth: Could not read or write one of the selected paths.", file=sys.stderr)
    except (RuntimeError, UnicodeError):
        print("localgrowth: Invalid path, text encoding or runtime state.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(entrypoint())
