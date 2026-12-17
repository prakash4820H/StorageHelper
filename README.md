# StorageHelper — Windows Drive Scanner, Safe Cleaner & App Mover

**The safest Windows storage cleaner: undo-first, no registry cleaning, no ads, local only.**

StorageHelper scans every drive for junk, finds ghost AppData folders left behind by uninstalled apps, cleans only what is safe (quarantine-first and undoable), and moves apps between drives without breaking them when it is actually possible. It has an optional local-AI planner. No installer, no account, no telemetry, no cloud.

## Screenshots

Real screenshots of the v1.2.0 app on a 3-drive Windows PC (username changed to `user`).

**Dashboard and scan results**

![Dashboard](docs/screenshots/01-dashboard.png)

**Scan results — 6,841 findings across three drives**

![Scan results](docs/screenshots/02-scan.png)

**Ghost folders — leftovers from apps that are no longer installed**

![Ghost folders](docs/screenshots/03-ghost-folders.png)

**Apps by drive — move plans with safety labels**

![Apps by drive](docs/screenshots/05-apps-by-drive.png)

## Download

Get `StorageHelper.exe` (v1.2.0, one file, 13 MB) from the [GitHub Release](https://github.com/prakash4820H/StorageHelper/releases/tag/v1.2.0). The release also has `SHA256SUMS.txt`:

```text
286c468f7bfc2be56aadd94c0c1e0ccee75bcbc17b65605610511829b0a2b661  StorageHelper.exe
```

Verify it in PowerShell: `Get-FileHash .\StorageHelper.exe -Algorithm SHA256`.

**Signing status:** the v1.2.0 exe is unsigned while the free SignPath Foundation application is pending. SmartScreen may warn on first run. The source code is open (MIT) and the checksum above lets you check the download.

## Quick start

```bat
dist\StorageHelper.exe                              :: packaged app (GUI with no args, CLI with args) — build with build_exe.bat
run.bat                                             :: opens the GUI from source (double-click works too)
python -m storage_helper drives                     :: which apps are on which drive (C:/D:/E:…), with usage
python -m storage_helper scan                       :: apps + junk, grouped by drive, rated 🟢🟡🔴
python -m storage_helper scan --json report.json    :: full report to JSON
python -m storage_helper scan --html report.html --csv report.csv :: offline HTML + CSV report
python -m storage_helper duplicates                 :: full-drive content-checked duplicate groups (read-only)
python -m storage_helper duplicates --root E:\ --html dups.html :: scan one folder/share and export
python -m storage_helper duplicates --root \\server\share --root \\wsl.localhost\Ubuntu :: SMB / WSL
python -m storage_helper ghosts                      :: AppData folders left behind by uninstalled apps (read-only)
python -m storage_helper ghosts --clean --yes        :: quarantine approved ghost folders (preview without --yes)
python -m storage_helper report --snapshot snap.json --html report.html --csv report.csv :: report from snapshot
python -m storage_helper scan --snapshot snap.json  :: save a snapshot for later diffing
python -m storage_helper scan --snapshot-dir snapshots --keep 12 :: timestamped history + latest weekly.json
python -m storage_helper diff snap_a.json snap_b.json  :: "what grew since last scan"
python -m storage_helper biggest --top 50           :: biggest files, WizTree-style (+ --drive E or --path \\server\share)
python -m storage_helper explain "C:\Windows\WinSxS"  :: "is it safe to delete?" + official safe action
python -m storage_helper system-cleanup             :: detect Windows.old / WinSxS / hiberfil (dry-run; --yes runs DISM)
python -m storage_helper clean                      :: dry-run preview by category (nothing touched)
python -m storage_helper clean --category "User temp files"           :: preview ONE category (nothing touched)
python -m storage_helper clean --category "User temp files" --yes   :: clean ONE approved category (quarantine-first)
python -m storage_helper clean --category "Recycle Bin (E:)" --yes  :: empty that drive's Recycle Bin (Clear-RecycleBin)
python -m storage_helper clean --category "User temp files" --yes --elevate :: retry only the items Windows denied, after one UAC prompt
python -m storage_helper clean --interactive        :: approve each category one by one
python -m storage_helper move --list                :: apps grouped by drive + safest move method each
python -m storage_helper move --app "Terraria" --target E:        :: launcher-aware plan (dry-run)
python -m storage_helper move --app "WSL" --target D: --yes       :: junction move (launch-verified, rollback on failure)
python -m storage_helper move --app "Terraria" --target E: --ai   :: optional local-AI plan (advisory, dry-run)
python -m storage_helper move --remove-junction "C:\Games\X"      :: remove a junction created by a move (data kept)
python -m storage_helper scan --ai-summary          :: one-paragraph AI summary of the scan
python -m storage_helper quarantine list            :: what is in quarantine, where it came from, and the retention policy
python -m storage_helper quarantine restore <name>  :: put one quarantined item back (byte-identical)
python -m storage_helper quarantine purge <name> --yes :: permanently delete ONE item (frees its bytes)
python -m storage_helper quarantine empty --yes     :: permanently delete the whole quarantine (this is what frees space)
python -m storage_helper quarantine prune --yes     :: apply the retention cap now (30 days / 2 GiB, oldest first)
python -m storage_helper --version
```

## GUI (warm light theme, tabbed workspace)
- **Drive header cards** — C:/D:/E: usage with health-colored bars (green <70%, amber 70–90%, red >90%)
- **Scan tab** — two-row toolbar with an accent primary Scan button, full-text search (`Ctrl+F`, `Esc` clears) and risk/drive filters (the drive filter matches `C:` and `C:\` alike). Click a heading to sort (▲/▼ shown); rows are risk-tinted; only the first 3,000 matches are inserted so a 46k-finding scan stays responsive (the status line says how many are hidden). Double-click or press Enter for the Explain panel, which shows the full path and the safety verdict first
- **Biggest tab** — biggest files/folders, each annotated with an explanation
- **Duplicates tab** — full-drive content-checked duplicate groups (size → quick sample → full BLAKE2b). Shows a suggested keeper, extra space, and skips online-only cloud files. Nothing is deleted automatically. Export an offline HTML report from here.
- **Ghost folders tab** — checks Local/Roaming/LocalLow AppData and ProgramData for folders no installed app, publisher, install folder, or running program matches. It also checks registry uninstall entries, Windows services, startup entries, recently run programs, shortcuts, scheduled tasks, environment/PATH, and running program paths; a folder referenced by any of them is kept and listed. System/Microsoft folders, links, and folders changed in the last 7 days are kept. Select rows and delete them only after confirmation; they go to Quarantine first.
- **Apps by drive tab** — grouped by drive with strategy badges; select an app and Move/AI act on the selection via a target-drive dropdown (no typing names); move plans open in a dialog with steps, risks, and junction warnings
- **Diff tab** — pick two snapshots, see what grew/shrank
- **Quarantine tab** — browse quarantined items, restore one, purge one, or empty the quarantine (purging/emptying is what actually frees space); the tab shows the auto-purge policy
- **Explain panel** — persistent bottom panel (what it is / is it safe / recommended action / what could break / source and checked date) instead of popups
- **Clean dialog** — scrollable per-category checklist (every category reachable, even on a small screen) + quarantine/permanent toggle; one Recycle Bin row per drive, emptied with Windows' `Clear-RecycleBin`; a restore point is attempted first and its outcome appears in the result summary (no blocking error popups), with a Cancel option when it isn't available. Results report quarantined bytes separately from permanently freed bytes. Items Windows refuses for lack of rights are listed as "needs administrator" (not as skipped), and one prompt offers to retry **just those paths** elevated (one UAC prompt).
- **Layout that survives small screens** — every table has a vertical scrollbar, the Explain panel and status bar are packed from the bottom up so they can never be pushed off-screen, windows have a minimum size and are centered, and the idle progress bar is hidden. Column widths keep risk, size, category and reason readable at the 1000 px minimum (long paths are shown in full in Explain). Toolbar and status text follow the active tab. `F5` rescans, `Ctrl+F` focuses search, `Esc` clears it, `Enter` opens Explain
- **Cancel, and a safe thread hand-off** — a Cancel button appears while a scan/biggest-files/biggest-folders read is running and discards its results (read-only work; cleaning and junction moves are never interrupted mid-write). Worker threads hand results to the Tk thread through a queue polled by `after`, never by calling Tk from the thread, so the window stays responsive and no callback is lost. Actions that are already running refuse to start twice
- **Warm light palette (Linger-inspired)** — off-white canvas, white bordered cards, pale sage toolbars, near-black primary buttons. All text/background pairs meet WCAG AA (≥4.5:1), risk rows use subtle tints, and the palette is covered by tests. Windows shows crisp text on scaled displays (per-monitor DPI awareness)

## How it works

### Scanner (read-only, deletes nothing)
- **Cloud-safe:** detects online-only OneDrive/cloud placeholders from Windows file attributes and never opens, hashes, or cleans them. This prevents a scan from downloading cloud files and filling the disk.
- **Size on disk:** records allocated bytes for sparse/compressed files (via Windows `GetCompressedFileSizeW`) beside logical size.
- Inventories installed apps from the Windows registry + Program Files **on every drive** — including Steam/Epic libraries and installer-managed apps placed directly in a drive root (e.g. `D:\LM Studio`), grouped by drive letter with per-drive usage. A drive-root folder counts as an app **only** when an installer left its own uninstaller there (`unins*.exe` / `Uninstall ….exe`) and the folder is not a project/source tree; a folder that merely contains an `.exe` (portable tool, repo, data) is user data, is never listed as an app and is never offered a junction move
- Finds junk: temp files, app caches, leftover installers, duplicate files in Downloads verified by streaming content hash (BLAKE2b, files ≥64 KB), large files, orphaned app data (leftovers from uninstalled apps), and Recycle Bins **on every drive** (not just C:, which is Storage Sense's blind spot) — each bin is reported as one aggregated row with its item count
- Rates every finding: 🟢 safe to delete · 🟡 review first · 🔴 never touch — with a reason for each
- Installed-app sizes use the registry's `EstimatedSize` when available (fast, approximate); otherwise the folder is measured. Registry apps are no longer re-sized when the Program Files scan finds the same path
- `biggest` lists the top-N largest files across all drives, each annotated with an explanation
- Sizes are **hardlink-aware** (each inode counted once), so WinSxS/Installer totals match Explorer instead of inflating
- System cleanup measures WinSxS in full, without the 20k-file quick-size cap (on this machine that is 14.6 GB real vs 3.0 GB capped)

### Explain panel + guided system cleanup
`explain <path>` (and the GUI button) answers *"what is this / is it safe / what's the right way to clean it"* for common folders (WinSxS, Windows\Installer, Package Cache, Windows.old, hiberfil/pagefile, Defender, Steam, Ollama, temp…). Safe actions run the **official Windows tool** (DISM / powercfg) — never hand-deleting system folders, and no blanket Disk Cleanup pass behind your back: Windows.old is removed through `cleanmgr /sageset:1` + `/sagerun:1` guidance, and the Recycle Bin uses `Clear-RecycleBin`. `system-cleanup` detects Windows.old at its real location — the sibling of the Windows folder (`C:\Windows.old`, derived from `%SystemRoot%`, so a Windows installed on D: is measured at `D:\Windows.old`), which the old code missed by looking inside `C:\Windows` — plus WinSxS, update cache and hiberfil.sys. The size is the full measured folder (no 20k cap); `scan` also lists it as a RED informational row so it is visible without opening system-cleanup, and anything inside it is a protected path for the cleaner. Removal is guidance only (Disk Cleanup > Clean up system files > Previous Windows installations, or `cleanmgr /sageset:1` then `/sagerun:1`); no code path runs `cleanmgr /verylowdisk` or bulk-deletes Windows.old. `--yes` runs the official DISM component cleanup only when WinSxS or the update cache is detected (dry-run by default, admin required; DISM does not remove Windows.old, and the CLI does not run it for a Windows.old-only result). The GUI measures these on a worker thread and only offers DISM when WinSxS or the update cache is detected — a Windows.old-only or hiberfil-only result shows Disk Cleanup / `powercfg` guidance instead.

### Safe cleaner
- Deletes **only 🟢 items**, only one category at a time with explicit per-category approval (`--category … --yes`, `--interactive`, or GUI per-category prompts). Blanket `--yes` is refused.
- **Quarantine-first:** confirmed cleans move items to `%LOCALAPPDATA%\StorageHelper\quarantine\` by default; permanent deletion needs explicit `--delete`. Quarantined bytes are still on disk — every result, log record and summary reports them as **quarantined/moved** (`quarantined_bytes`), never as freed; `freed_bytes` only counts bytes actually deleted. The reported size is re-measured at the destination, so a stale scan size cannot inflate it. Space is freed only by `quarantine purge <name> --yes` or `quarantine empty --yes` (GUI: Quarantine tab → Purge selected / Empty). Those commands report the bytes they actually removed, measured per entry after a successful delete; a failed delete reports `0 B`, never its pre-measured size. `quarantine restore <name>` puts the item back at the original path recorded in `clean_log.jsonl`, byte-identically. `clean_log.jsonl` keeps the original `quarantined` record and its undo string, and appends `quarantine_purged` / `quarantine_emptied` records.
- **Restore point first, when elevated:** only `Checkpoint-Computer` is used (never silently changes System Protection settings). Without admin the attempt is skipped before PowerShell runs, the GUI asks once whether to continue (quarantine keeps it undoable), and the outcome is one short line in the summary — never raw `CategoryInfo` error text, never a blocker.
- **Recycle Bins** are emptied with Windows' own `Clear-RecycleBin -DriveLetter X -Force`, not file-by-file, and are always permanent (they hold already-deleted files). The CLI routes `--category "Recycle Bin (E:)" --yes` through the same command instead of silently skipping it. Windows PowerShell 5.1's **first** `-Force` call in a fresh session always reports "The system cannot find the path specified" (PowerShell issue #6743, reproducible with `-WhatIf`), so each bin is cleared with a second call in the same session and only that result is reported — otherwise a successful clean looked like a failure
- **Administrator retry, per item:** a file that Windows refuses with "Access is denied" is not silently dropped. It is listed as *needs administrator* with its size (never counted as freed), and `--elevate` (or the GUI prompt) re-runs the same quarantine/delete for **only those paths** in an administrator copy of the program, after one UAC prompt; that process exits when the short list is done. Protected paths and drive roots are re-checked in the elevated child, so elevation never becomes a way around the safety rails. A sharing violation (file in use, `WinError 32`) or a read-only attribute is not an admin problem — Python raises `PermissionError` for all three, so the numeric Windows code decides: read-only attributes are cleared in place, and files in use stay skipped with the plain-English reason "in use by another program".
- Hard-blocked paths can never be deleted: `Windows`, `Program Files` (any drive), `System Volume Information`, `Recovery`, `WindowsApps` (temp folders are the explicit allowance), plus drive roots; `$Recycle.Bin` is never touched file-by-file

### App mover (is it even possible? sometimes!)
Apps have registry entries, services, and hardcoded paths — blindly copying a folder breaks many of them. In order of safety:

1. **Store apps** (detected via `WindowsApps`) — guided to Windows' built-in Settings → Apps → Move.
2. **Launcher-aware move** — Steam games move *with their `appmanifest_*.acf`* (or Steam redownloads them); Epic needs its `.item` manifest `InstallLocation` rewritten. The plan finds the real manifest files on your machine.
3. **Uninstall + reinstall** — preferred whenever an uninstaller/installer method exists. The tool prints exact guided steps; it never auto-uninstalls.
4. **Junction move** — otherwise: the preflight refuses a target on the same drive (a junction there frees no space), insufficient free space and running processes before anything is created on disk; the copy reports progress and can be cancelled, and a cancelled/failed copy is removed rather than left behind; the finished copy is verified **byte for byte** (BLAKE2b per file, not just count/size) before the original is touched; the original is replaced with a Windows junction (`mklink /J`) and **launch-verified**. The launcher is chosen by name match with the folder/app, never "the biggest `.exe`"; when several unrelated binaries exist, launch verification is skipped instead of guessing, and a launcher that forks a child and exits (even non-zero) counts as started while a genuinely non-startable binary is reported. Any later failure **automatically rolls back** — junction removed, partial copy deleted, backup restored in place — and a backup that cannot be deleted is surfaced as a warning (never swallowed) instead of claiming the space was freed. `move --remove-junction` undoes a junction without touching the data.
5. **Manual** — a drive-root folder that looks like a source tree/repo (`.git`, `package.json`, `pyproject.toml`, `.sln`, …) is never offered a junction, and a drive-root folder without an installer-written uninstaller is not treated as an app at all, so code checkouts and portable tool folders stop appearing as movable apps.
6. **Hard-blocked** — Windows, drivers, antivirus/security, Office, and licensed engineering software (SolidWorks, AutoCAD, ANSYS, MATLAB, Altium, Creo, Inventor, Revit, LabVIEW, CATIA, Abaqus…). Reinstall only.

### Ghost folders
- `ghosts` (and the GUI Ghost folders tab) scans AppData Local, Roaming, LocalLow, and ProgramData. A folder is flagged only when its name matches no installed app name, publisher, install-folder name, uninstaller name, running process, or Windows system allowlist; links/junctions are skipped and folders changed in the last 7 days are kept (`--grace-days N` changes that). Vendor containers are checked one level down so only the leftover child is offered.
- Before offering a folder, it also searches usage evidence: registry uninstall entries, Windows services, Run/RunOnce startup keys, App Paths, recently run programs, Desktop/Start Menu shortcuts, scheduled tasks, environment/PATH programs, and running process executable paths. A folder referenced by any existing software is kept and printed under "Kept ... folder(s) that existing software references", with the source. Each ghost's reason line says how many evidence entries were checked with no reference found.
- Nothing is deleted without approval: `ghosts --clean` is a dry run, `ghosts --clean --yes` quarantines (or add `--permanent`), and the GUI asks before moving selected folders to Quarantine. Findings use one category so the existing restore-point/quarantine/undo flow applies.

### Duplicates + reports
- `duplicates` (and the GUI Duplicates tab) scans all drives or `--root` paths (including SMB shares and `\\wsl.localhost`). It groups by size, checks a quick sample, then streams a full BLAKE2b hash. Hardlinks are counted once; cloud placeholders are skipped; the suggested keeper is only a hint and nothing is deleted automatically.
- `scan --html report.html --csv report.csv`, `duplicates --html ... --csv ...`, and `report --snapshot snap.json --html ... --csv ...` write offline reports. The HTML file has inline styles only and needs no network or extra package.
- `biggest --path <folder-or-UNC>` scans a chosen folder, network share, or WSL path.

### Scan snapshots + diff
`scan --snapshot` saves one snapshot; `scan --snapshot-dir snapshots --keep 12` writes `snapshot-YYYYmmdd-HHmmss.json`, keeps the newest 12, and refreshes `snapshots\weekly.json` as the latest copy. `diff old new` answers *"what grew since last week"* grouped by top folder and junk category — the WizTree CSV-export hack, built in. The scheduled task now uses the timestamped form, so weekly history is kept instead of one file being overwritten.

### Optional local AI (Phase 4, off by default)
Works with your local Ollama models: it uses `qwen3.5:4b-q4_K_M` when installed, otherwise picks any installed chat model automatically (`--model` overrides). If no usable model is installed, it fails with the list of installed models and an `ollama pull` hint. The model is **advisory only**:
- It reads a **bounded manifest of one app** (~1.5k tokens: counts, top folders/exes, targeted hardcoded-path grep hits in small config files — never file contents or every file)
- It replies with strict JSON `{strategy, steps, risks, verify_steps, confidence}`; invalid replies are retried up to 3 times, then it falls back to the rule-based plan
- **Code enforces safety after the model replies:** blocklist/protected-path checks run on the plan, execution only happens through the tested launcher/junction/reinstall functions, and `--yes` is still required. The model never gets shell access.
- All AI I/O is logged to `ai_log.jsonl`. If Ollama isn't running, everything falls back gracefully.

## Free signing, privacy and distribution
- See `SIGNING.md` for the free SignPath Foundation signing steps and winget steps. No paid certificate is required.
- See `PRIVACY.md` for the short privacy promise.
- Run `scripts\write_checksums.ps1` after a build to write `dist\SHA256SUMS.txt` for release files.
- Releases are published on [GitHub Releases](https://github.com/prakash4820H/StorageHelper/releases) with `StorageHelper.exe` and `SHA256SUMS.txt`.

## Trust positioning (the anti-CCleaner promise)
- **No registry cleaner, ever** — Reddit consensus is they're harmful; we only *read* uninstall keys
- **No telemetry, no ads, no auto-update surprises** — everything runs locally; the only network call is to your own Ollama
- **Open source** — audit exactly what gets deleted/moved; every action is logged (`clean_log.jsonl`, `ai_log.jsonl`)
- **Quarantine-first**: confirmed cleans quarantine by default; permanent delete needs explicit `--delete`
- **Bounded quarantine**: purges entries moved more than **30 days** ago, then deletes oldest-first until the folder is at most **2 GiB** (`QUARANTINE_MAX_AGE_DAYS` / `QUARANTINE_MAX_BYTES`). Age is the move time from `clean_log.jsonl` (file timestamp if unlogged). Enforced automatically after each quarantining clean of the default folder, and on demand with `quarantine prune` (dry-run unless `--yes`); the result carries a `retention` block (`removed`, `bytes`, `kept`, `policy`) and purged bytes are logged. A caller-supplied `--quarantine` folder is never trimmed by the app.

## Project layout
```
storage_helper/
  models.py     risk levels, blocklist, protected/system/store path checks
  scanner.py    multi-drive inventory, junk detection, biggest files, hardlink-aware sizes
  cleaner.py    green-only, per-category approval, restore point, quarantine-first, undo log
  mover.py      store/launcher/reinstall/junction strategies, launch-verify + rollback, junction removal
  knowledge.py  explain-this-folder table + official safe actions (DISM/cleanmgr/powercfg)
  snapshots.py  scan snapshots + "what grew" diff
  filesystem.py cloud-placeholder detection + size-on-disk helpers
  duplicates.py full-drive duplicate groups with keeper suggestion
  ghosts.py     ghost-folder detector (AppData leftovers of uninstalled apps, conservative matching)
  reports.py    offline HTML and CSV reports
  ai.py         optional Ollama planner (advisory only, bounded manifest, validated plans)
  __main__.py   CLI (drives / biggest / explain / system-cleanup / diff / scan / clean / quarantine / move)
  gui.py        Tkinter GUI: warm light tabbed workspace (scan/biggest/duplicates/ghost folders/apps by drive/diff/quarantine, explain panel, clean/move dialogs)
  launcher.py   exe entry point (GUI with no args, CLI with args)
pyproject.toml  version, console entry point (storage-helper), ruff config
tests/          unittest suite (320+ tests, incl. GUI smoke, CLI, content-hash, elevation and real-junction tests)
run.bat         GUI launcher
```

## Tests
```bat
python -m unittest discover -s tests -v
```

## v1.0 — Ship it
- **Packaged exe:** `build_exe.bat` builds `dist\StorageHelper.exe` from the committed `StorageHelper.spec` (single file, icon, console mode so the CLI works). No args → GUI; with args → CLI.
- **Scheduled snapshots:** `scripts\setup_scheduled_snapshot.ps1` registers a weekly read-only snapshot (Task Scheduler, Sunday 9am) with timestamped history and 12-snapshot retention. `-WhatIf` dry-runs it. It never deletes or moves user data (only old snapshots).
- **GUI parity:** Diff view (pick two snapshots), Biggest folders view, per-drive results — matching the CLI.
- **Parallel scan:** `biggest` scans drives in parallel threads (I/O-bound, ~2× realistic).
- **Open source:** MIT licensed, CI runs the test suite on GitHub Actions (`.github/workflows/ci.yml`).

## Detailed report — what was built and verified

### Feature inventory (all verified on a real 3-drive machine)
| Area | What it does | Verified how |
|---|---|---|
| Multi-drive inventory | Registry + Program Files + Steam/Epic + drive-root apps on C:/D:/E:, deduplicated (container vs contained), registry `EstimatedSize` where available, grouped by drive | Real `drives` run: 115 apps in ~10 s — C: 93/25.3 GiB, D: 17/88.1 GiB, E: 5/3.9 GiB |
| Junk scanner | Temp, caches, one aggregated Recycle Bin row **per drive**, leftover installers, content-hash duplicates ≥64 KB, large files, orphaned app data; 🟢🟡🔴 graded with reasons | Real `scan`: 8,126 findings in ~22 s (33k Recycle Bin files collapsed to 3 rows; 50 verified duplicates) |
| Biggest files/folders | Top-N across all drives (parallel threads), each with an explanation | Real `biggest --drive E`: Docker vhdx 16.6 GB, duplicated Ollama blobs found |
| Explain + safe actions | 16-folder knowledge table; safe actions run official tools (DISM/cleanmgr/powercfg), never raw deletes | Unit tests + real `explain` runs |
| Guided system cleanup | Detects Windows.old at the real `%SystemRoot%` sibling path (also shown as a RED scan row), WinSxS/update cache/hiberfil; measures them without the quick cap; DISM offered only for component-store targets; Windows.old is guidance-only | Unit tests + real detection: WinSxS 14.6 GB (vs 3.0 GB capped), hiberfil 6.3 GB |
| Safe cleaner | 🟢 only, per-category approval, restore point when elevated, quarantine-first with restore/purge/empty commands, 30-day/2 GiB retention cap, protected paths hard-blocked | Dry-runs, blanket-`--yes` refusal, quarantine restore round-trip, truthful quarantined-vs-freed accounting, purge byte matching, retention trimming, CLI Recycle-Bin routing verified |
| App mover (5 strategies) | Store → launcher-aware (Steam `.acf` / Epic `.item`) → reinstall → junction (launch-verified + rollback) → hard-blocked | Dry-run plans verified on real apps (Terraria `.acf` found, Office blocked) |
| Snapshots + diff | Timestamped JSON snapshots; `diff` groups growth by top folder/category | Two-scan diff verified |
| Optional local AI | Bounded 1-app manifest (~1.5k tokens), strict-JSON plans, code-validated, advisory only | Real Ollama plan + scan summary verified; fake-client tests for failure modes |
| Ghost folder finder | Finds AppData/ProgramData leftovers with no matching app, service, startup entry, shortcut, task, or running program; keeps referenced and recent folders; quarantine-first cleanup | Unit tests + real run: 39 ghosts (1.1 GB), 27 referenced folders kept |
| GUI | Warm light tabbed workspace: drive cards, debounced search + sortable scan columns, biggest, duplicates, ghost folders, apps-by-drive, diff, quarantine (restore/purge/empty), explain panel with path + verdict, scrollable clean dialog with Cancel, themed move plan, cancellable scan/biggest with queue-based worker hand-off; scanning, system-cleanup detection and long actions run on worker threads | Driven walkthrough of every button, filter, sort, selection, dialog and cancel path against fixtures; min (1000×660) and tall (1160×900) window bounds checked; window-by-window renders; palette contrast computed in tests |
| Packaging | Spec included (no longer gitignored), single-file exe (icon, GUI+CLI dispatch), version/entry point, scheduled timestamped snapshots, CI with ruff + tests + exe smoke | Exe CLI smoke-verified; scheduler `-WhatIf` dry-run |

### Safety model (why this tool doesn't break PCs)
1. **Scanner is read-only** — it cannot delete or move anything, by construction.
2. **Cleaner is green-only + per-category** — no blanket deletes; yellow/red are never auto-touched; protected/system/program paths are refused in code (not just UI).
3. **Quarantine-first** — confirmed cleans move files to `%LOCALAPPDATA%\StorageHelper\quarantine\`; `quarantine list|restore|empty` (and the GUI Quarantine tab) use the undo paths in `clean_log.jsonl`. Permanent deletion needs explicit `--delete`.
4. **Mover prefers the safest method** — launcher-native first, reinstall over junction, junction only after free-space/process preflight and with copy verification + automatic rollback; projects are never junctioned and drivers/security/Office/engineering software are hard-blocked even if the AI asks.
5. **AI is advisory** — bounded context, validated JSON, blocklist enforced *after* the model replies; the model has no shell access and cannot approve its own plan.
6. **Official tools for system cleanup** — DISM/cleanmgr/powercfg instead of hand-deleting WinSxS/Windows.old/hiberfil.

### Real-machine findings (illustrative, from verification runs)
- 16.6 GB Docker virtual disk on E: — the single biggest file
- Ollama models stored **twice** (~26 GB of blob + `.studio_links` duplicates)
- 11.9 GB in E:'s Recycle Bin (33,664 items) + 456 MB in C:'s — invisible to OS-drive-only tools
- Cyberpunk 2077 (62.2 GB) already on D: via Steam — no move needed

### Test coverage
320+ unittest tests across scanner content-hash duplicate detection, drive-root app classification, quarantine honesty/purge/retention/GUI wiring, driven GUI walkthrough (every tab/control/dialog/cancel path), GUI layout/contrast/sort/filter/scroll-cap checks, junction-move preflight/cancel/byte-verification/real-rollback/launcher-selection, Windows.old real-path detection/guidance, per-item administrator retry (including locked-file and read-only handling), cleaner safety rails/quarantine round-trips, CLI Recycle-Bin routing, mover blocklist/fallback/rollback + a real junction create-and-remove test, AI manifest/validation/loop-cap, snapshots/history pruning, hardlink accounting, parallel biggest + truncation stats, launcher detection, and GUI smoke (sortable headings, system-cleanup routing). Run: `python -m unittest discover -s tests -v`. CI (`.github/workflows/ci.yml`) runs ruff, the suite, `compileall`, builds the exe from the spec and smoke-tests it on Windows.

### What was deliberately NOT built
- No registry cleaner (harmful — Reddit consensus, Microsoft guidance)
- No auto-delete scheduling (snapshots are read-only)
- No MFT-level parsing (speed-vs-safety trade-off; see limitations)
- No telemetry, accounts, hosting, or auto-updates

## Honest limitations
- **Not WizTree-fast.** WizTree reads the NTFS `$MFT` directly in one sequential pass (admin, NTFS-only, C-level parser). We walk directories with Python (`os.scandir` + per-file `stat`), so we're seconds-to-a-minute on big drives, not milliseconds. The trade-off is portability and safety — no low-level disk parsing, no admin needed to scan.
- Last-used dates aren't available from the registry, so "unused app" detection is heuristic (orphaned data = strong signal, but always review 🟡 items).
- Installed-app sizes from the registry's `EstimatedSize` are approximate; folder-scanned apps are measured exactly (hardlink-aware).
- The junk scan's duplicate detection covers Downloads only and ignores files under 64 KB. The separate `duplicates` command and Duplicates tab cover all drives (or chosen paths), skip cloud placeholders, and show a suggested keeper.
- No treemap and no MFT-level scanning yet; `biggest` caps at 100,000 files per root and now says when it hit the cap instead of silently truncating.
- Junction moves can't fix apps that hardcode paths in databases/configs — that's why launcher/reinstall moves are preferred and rollback exists. Launch verification starts the real exe and waits 3 s; a launcher that forks and exits non-zero can still be misjudged, so the rollback result is reported honestly.
- Some folders need admin rights; run as Administrator for a complete scan and for DISM/restore-point actions.
- The local AI is a reviewer, not a guarantee: a 4B model can miss registry keys or be over/under-cautious. It proposes; deterministic code disposes.
