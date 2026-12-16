# LocalGrowth

**Find which folders grew since your last check. Read-only scans. No deletion.**

A disk usage report shows what's large **now**. LocalGrowth compares two snapshots to show **what changed**. In the example below, dependencies shrank but one cache grew by 2.3 GiB. That's the folder worth investigating first.

![Synthetic LocalGrowth comparison: net +1.8 GiB; tool cache sessions +2.3 GiB; dependencies −426 MiB.](preview.svg)

[Try it](#try-it) · [Save a baseline](#save-and-compare-two-snapshots) · [Share without folder names](#share-without-folder-names) · [По-русски](#ru)

## Try it

Download [localgrowth.py](localgrowth.py) and run with **Python 3.10+**. There are no runtime dependencies. If `python` isn't recognized, try `py` on Windows or `python3` on macOS/Linux.

```sh
python localgrowth.py demo
python localgrowth.py demo --format html --out example.html
```

Open `example.html` in a browser. Both commands use fictional data and do not scan your computer. The [HTML example file](demo.html) and [names-free Markdown sample](demo-share.md) are also included.

## Save and compare two snapshots

Run this from a folder where you want to save the results. Replace `my-project` with the path to one project, cache or output folder you want to measure. Keep the script and snapshots outside the measured directory.

```sh
python localgrowth.py snapshot "./my-project" --label "project" --out yesterday.json
```

Later, after using your tools or doing a render, scan the **same directory** with the **same label and depth**:

```sh
python localgrowth.py snapshot "./my-project" --label "project" --out today.json
python localgrowth.py diff yesterday.json today.json
python localgrowth.py diff yesterday.json today.json --format html --out changes.html
```

The report shows growth, decreases and net change. HTML opens locally with no JavaScript or external resources. Text is the default; Markdown and JSON are available too. To troubleshoot a snapshot, run `python localgrowth.py inspect today.json`.

| Option | Behavior |
| --- | --- |
| `snapshot --depth 1` | Group all descendants by top-level folder. |
| `snapshot --depth 2` | Default. Keep files directly under a folder separate; include descendants below the second level in one bucket. |
| `diff --top 5` | Show the five largest changes in each direction; totals still include all changes. |
| `diff --metric allocated` | Compare reported file blocks, **only** if available for every included file in both snapshots. |

Each file belongs to one group, so totals don't count a folder and its children twice. A row ending in `/…` includes that folder's descendants; `[direct files]` excludes subfolders. A folder move may appear as one increase and one decrease with zero net change.

## Share without folder names

```sh
python localgrowth.py diff yesterday.json today.json --share --format markdown --out share.md
```

This omits directory names, your label and capture times. It works with all four report formats, not just Markdown. **Share the report, not the snapshot files.** Sizes and counts may still reveal information; review the result first.

Snapshot JSON stores the label you choose, capture time, relative folder groups and metadata totals, not absolute paths, per-file names or file contents. Nothing is uploaded. The only files the program writes are requested new snapshots or reports; it refuses to overwrite existing ones. It does not guess which files are safe to delete.

## What the numbers do and don't tell you

- **Logical bytes** are the regular files' apparent sizes. **Allocated bytes** come from filesystem-reported blocks when available, typically on Unix. Neither number is the volume's free space. Hard links or shared blocks may be counted per file path. Sparse files, compression, metadata, alternate streams and files outside the selected folder can all change what the volume reports.
- The walk is limited to the explicit directory. It skips symlinks, Windows reparse points, offline entries, other devices when recognized, repeated directory identities, and special files. Use **local, trusted directories**. No network APIs are used, but selecting a network-mounted filesystem can cause OS network I/O. A root that is itself a link or offline directory is refused.
- Unreadable or vanished entries, detected directory mutations or scan limits make a snapshot **partial**. It can be inspected but **cannot generate a diff**. Otherwise missing entries might look like files got smaller. Defaults: 250,000 entries, approximately 30 seconds, up to 30,000 folder groups and 128 nested directories. Time limits cannot interrupt a blocked filesystem operation.
- A scan is not atomic. Wait for active copies, downloads or renders to finish if you want a steady measurement. A file can still change without its parent folder's metadata changing. Where descriptor-based directory traversal isn't available, link checks have a race window. Do not scan trees other processes could maliciously replace during the walk.
- A matching label and depth only confirm compatibility, **not** that you selected the same folder both times. LocalGrowth does not save an absolute path or machine identifier to verify it for you.

Capture exit codes: `0` successful in scope, `3` partial snapshot saved, `2` invalid inputs or I/O error. Comparison returns `2` if a snapshot is partial or incompatible. Report files and snapshots are limited to 16 MiB.

## Why this exists

Users have reported agent storage growth in [Codex](https://github.com/openai/codex/issues/34061) and [Claude Code](https://github.com/anthropics/claude-code/issues/24207). This is a general folder comparison tool; it doesn't diagnose those issues or require either product.

[gdu](https://github.com/dundee/gdu) is an interactive disk usage analyzer. [DiskGrowthMonitor](https://github.com/winrich/DiskGrowthMonitor) and [space-report](https://github.com/liquidguru/space-report) also compare snapshots. LocalGrowth is for when you want a portable, single-file tool with no runtime dependencies, a report you can share without folder names, and no comparison when a scan is incomplete.

## Development

```sh
python -B -m unittest -v
```

Tests use temporary fixtures only. The initial release was verified on Linux. The portable code uses Windows reparse safeguards, but real Windows and macOS runs have not yet been verified. Optional install from the project root: `python -m pip install .` adds the `localgrowth` command.

<a id="ru"></a>
## По-русски

LocalGrowth показывает, **какие папки выросли между двумя замерами**. Он не читает содержимое файлов при сканировании и ничего не удаляет. Попробуй без доступа к своим папкам: `py localgrowth.py demo`.

```powershell
py localgrowth.py snapshot "./мой-проект" --label "проект" --out before.json
# После загрузки, сборки или рендера:
py localgrowth.py snapshot "./мой-проект" --label "проект" --out after.json
py localgrowth.py diff before.json after.json
py localgrowth.py diff before.json after.json --share --format html --out share.html
```

Замеряй одну и ту же папку. Снимки храни отдельно. Режим `--share` убирает из отчёта названия папок, метку и время замера, но оставляет размеры и счётчики. Если замер неполный, программа не показывает сомнительную разницу. Изменение размеров файлов не обязательно равно изменению свободного места на диске.

[MIT License](LICENSE)
