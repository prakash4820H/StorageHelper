# StorageHelper — Windows Drive Scanner, Safe Cleaner & App Mover

A local Windows utility that scans every drive for junk, safely cleans only what's safe to delete, and moves apps between drives without breaking them (when it's actually possible) — with an optional local-AI planner.

**No installs needed** — just Python 3 (already on this machine). No hosting, accounts, telemetry, or cloud anything. The only network call the app can make is to your own local Ollama.

## Quick start

```bat
dist\StorageHelper.exe                              :: packaged app (GUI with no args, CLI with args) — build with build_exe.bat
run.bat                                             :: opens the GUI from source (double-click works too)
python -m storage_helper drives                     :: which apps are on which drive (C:/D:/E:…), with usage
python -m storage_helper scan                       :: apps + junk, grouped by drive, rated 🟢🟡🔴
python -m storage_helper scan --json report.json    :: full report to JSON
python -m storage_helper scan --snapshot snap.json  :: save a snapshot for later diffing
python -m storage_helper diff snap_a.json snap_b.json  :: "what grew since last scan"
python -m storage_helper biggest --top 50           :: biggest files, WizTree-style (+ --drive E)
python -m storage_helper explain "C:\Windows\WinSxS"  :: "is it safe to delete?" + official safe action
python -m storage_helper system-cleanup             :: detect Windows.old / WinSxS / hiberfil (dry-run; --yes runs DISM)
python -m storage_helper clean                      :: dry-run preview by category (nothing touched)
python -m storage_helper clean --category "User temp files" --yes   :: clean ONE approved category (quarantine-first)
python -m storage_helper clean --interactive        :: approve each category one by one
python -m storage_helper move --list                :: apps grouped by drive + safest move method each
python -m storage_helper move --app "Terraria" --target E:        :: launcher-aware plan (dry-run)
python -m storage_helper move --app "WSL" --target D: --yes       :: junction move (launch-verified, rollback on failure)
python -m storage_helper move --app "Terraria" --target E: --ai   :: optional local-AI plan (advisory, dry-run)
python -m storage_helper move --remove-junction "C:\Games\X"      :: remove a junction created by a move (data kept)
python -m storage_helper scan --ai-summary          :: one-paragraph AI summary of the scan
```

## GUI (dark theme, tabbed workspace)
- **Drive header cards** — C:/D:/E: usage with health-colored bars (green <70%, amber 70–90%, red >90%)
- **Scan tab** — live search, risk (🟢🟡🔴) + drive filters, click-to-sort, color-coded rows, size bars; double-click a row for the Explain panel
- **Biggest tab** — biggest files/folders, each annotated with an explanation
- **Apps by drive tab** — grouped by drive with strategy badges; select an app and Move/AI act on the selection via a target-drive dropdown (no typing names); move plans open in a dialog with steps, risks, and junction warnings
- **Diff tab** — pick two snapshots, see what grew/shrank
- **Explain panel** — persistent bottom panel (what it is / is it safe / safe action) instead of popups
- **Clean dialog** — per-category checkboxes + quarantine/permanent toggle; restore point attempted first
- Status bar with scan progress; same safety rules as the CLI everywhere

## How it works

### Scanner (read-only, deletes nothing)
- Inventories installed apps from the Windows registry + Program Files **on every drive** — including Steam/Epic libraries and apps installed directly in a drive root (e.g. `D:\VS Code`, `E:\Ollama`), grouped by drive letter with per-drive usage
- Finds junk: temp files, app caches, Recycle Bins **on every drive** (not just C:, which is Storage Sense's blind spot), leftover installers, duplicate & large files in Downloads, orphaned app data (leftovers from uninstalled apps)
- Rates every finding: 🟢 safe to delete · 🟡 review first · 🔴 never touch — with a reason for each
- `biggest` lists the top-N largest files across all drives, each annotated with an explanation
- Sizes are **hardlink-aware** (each inode counted once), so WinSxS/Installer totals match Explorer instead of inflating

### Explain panel + guided system cleanup
`explain <path>` (and the GUI button) answers *"what is this / is it safe / what's the right way to clean it"* for common folders (WinSxS, Windows\Installer, Package Cache, Windows.old, hiberfil/pagefile, Defender, Steam, Ollama, temp…). Safe actions run the **official Windows tool** (DISM / cleanmgr / powercfg) — never hand-deleting system folders. `system-cleanup` detects Windows.old, WinSxS and hiberfil.sys; `--yes` runs the official DISM component cleanup (dry-run by default, admin required).

### Safe cleaner
- Deletes **only 🟢 items**, only one category at a time with explicit per-category approval (`--category … --yes`, `--interactive`, or GUI per-category prompts). Blanket `--yes` is refused.
- **Quarantine-first:** confirmed cleans move items to `./quarantine/` by default (undoable, with instructions in `clean_log.jsonl`); permanent deletion needs explicit `--delete`
- Attempts a Windows Restore Point first (failure is reported gracefully, e.g. not admin)
- Hard-blocked paths can never be deleted: `Windows`, `Program Files` (any drive), `System Volume Information`, `$Recycle.Bin`, `Recovery`, `WindowsApps` (temp folders are the explicit allowance), plus drive roots

### App mover (is it even possible? sometimes!)
Apps have registry entries, services, and hardcoded paths — blindly copying a folder breaks many of them. In order of safety:

1. **Store apps** (detected via `WindowsApps`) — guided to Windows' built-in Settings → Apps → Move.
2. **Launcher-aware move** — Steam games move *with their `appmanifest_*.acf`* (or Steam redownloads them); Epic needs its `.item` manifest `InstallLocation` rewritten. The plan finds the real manifest files on your machine.
3. **Uninstall + reinstall** — preferred whenever an uninstaller/installer method exists. The tool prints exact guided steps; it never auto-uninstalls.
4. **Junction move** — otherwise: copy folder to the other drive, replace the original with a Windows junction (`mklink /J`), **launch-verify** the main `.exe`, and **automatically roll back** if verification fails. A visible warning notes junctions can break app updates/uninstallers; `move --remove-junction` undoes one.
5. **Hard-blocked** — Windows, drivers, antivirus/security, Office, and licensed engineering software (SolidWorks, AutoCAD, ANSYS, MATLAB, Altium, Creo, Inventor, Revit, LabVIEW, CATIA, Abaqus…). Reinstall only.

### Scan snapshots + diff
`scan --snapshot` saves a timestamped snapshot; `diff old new` answers *"what grew since last week"* grouped by top folder and junk category — the WizTree CSV-export hack, built in.

### Optional local AI (Phase 4, off by default)
Works with your local Ollama models (`qwen3.5:4b-q4_K_M` by default, `--model` to override; you also have `qwen3.5:9b`, `2b`, `nemotron-3-nano:4b` installed). The model is **advisory only**:
- It reads a **bounded manifest of one app** (~1.5k tokens: counts, top folders/exes, targeted hardcoded-path grep hits in small config files — never file contents or every file)
- It replies with strict JSON `{strategy, steps, risks, verify_steps, confidence}`; invalid replies are retried up to 3 times, then it falls back to the rule-based plan
- **Code enforces safety after the model replies:** blocklist/protected-path checks run on the plan, execution only happens through the tested launcher/junction/reinstall functions, and `--yes` is still required. The model never gets shell access.
- All AI I/O is logged to `ai_log.jsonl`. If Ollama isn't running, everything falls back gracefully.

## Trust positioning (the anti-CCleaner promise)
- **No registry cleaner, ever** — Reddit consensus is they're harmful; we only *read* uninstall keys
- **No telemetry, no ads, no auto-update surprises** — everything runs locally; the only network call is to your own Ollama
- **Open source** — audit exactly what gets deleted/moved; every action is logged (`clean_log.jsonl`, `ai_log.jsonl`)
- **Recycle-Bin-first**: confirmed cleans quarantine by default; permanent delete needs explicit `--delete`

## Project layout
```
storage_helper/
  models.py     risk levels, blocklist, protected/system/store path checks
  scanner.py    multi-drive inventory, junk detection, biggest files, hardlink-aware sizes
  cleaner.py    green-only, per-category approval, restore point, quarantine-first, undo log
  mover.py      store/launcher/reinstall/junction strategies, launch-verify + rollback, junction removal
  knowledge.py  explain-this-folder table + official safe actions (DISM/cleanmgr/powercfg)
  snapshots.py  scan snapshots + "what grew" diff
  ai.py         optional Ollama planner (advisory only, bounded manifest, validated plans)
  __main__.py   CLI (drives / biggest / explain / system-cleanup / diff / scan / clean / move)
  gui.py        Tkinter GUI: tabbed dark UI (scan/biggest/apps/diff, explain panel, clean/move dialogs)
  launcher.py   exe entry point (GUI with no args, CLI with args)
tests/          unittest suite (63 tests, incl. GUI smoke tests)
run.bat         GUI launcher
```

## Tests
```bat
python -m unittest discover -s tests -v
```

## v1.0 — Ship it
- **Packaged exe:** `build_exe.bat` builds `dist\StorageHelper.exe` (single file, icon, no Python install needed). No args → GUI; with args → CLI.
- **Scheduled snapshots:** `scripts\setup_scheduled_snapshot.ps1` registers a weekly read-only snapshot (Task Scheduler, Sunday 9am). `-WhatIf` dry-runs it. It never deletes or moves anything.
- **GUI parity:** Diff view (pick two snapshots), Biggest folders view, per-drive results — matching the CLI.
- **Parallel scan:** `biggest` scans drives in parallel threads (I/O-bound, ~2× realistic).
- **Open source:** MIT licensed, CI runs the test suite on GitHub Actions (`.github/workflows/ci.yml`).

## Detailed report — what was built and verified

### Feature inventory (all verified on a real 3-drive machine)
| Area | What it does | Verified how |
|---|---|---|
| Multi-drive inventory | Registry + Program Files + Steam/Epic + drive-root apps on C:/D:/E:, deduplicated (container vs contained), grouped by drive | Real `drives`/`move --list` runs: C: 95 apps/23.8 GB, D: 18/85.6 GB, E: 7/5.0 GB |
| Junk scanner | Temp, caches, Recycle Bins **per drive**, leftover installers, duplicates, large files, orphaned app data; 🟢🟡🔴 graded with reasons | Real `scan`: green 10.8 GB, yellow 21.4 GB, red 20.2 GB |
| Biggest files/folders | Top-N across all drives (parallel threads), each with an explanation | Real `biggest --drive E`: Docker vhdx 16.6 GB, duplicated Ollama blobs found |
| Explain + safe actions | 16-folder knowledge table; safe actions run official tools (DISM/cleanmgr/powercfg), never raw deletes | Unit tests + real `explain` runs |
| Guided system cleanup | Detects Windows.old/WinSxS/hiberfil; `--yes` runs DISM component cleanup | Dry-run verified (WinSxS 3.0 GB, hiberfil 6.3 GB detected) |
| Safe cleaner | 🟢 only, per-category approval, restore point, quarantine-first + undo log, protected paths hard-blocked | Dry-runs + blanket-`--yes` refusal verified; 4000 items/142 MB preview in one run |
| App mover (5 strategies) | Store → launcher-aware (Steam `.acf` / Epic `.item`) → reinstall → junction (launch-verified + rollback) → hard-blocked | Dry-run plans verified on real apps (Terraria `.acf` found, Office blocked) |
| Snapshots + diff | Timestamped JSON snapshots; `diff` groups growth by top folder/category | Two-scan diff verified |
| Optional local AI | Bounded 1-app manifest (~1.5k tokens), strict-JSON plans, code-validated, advisory only | Real Ollama plan + scan summary verified; fake-client tests for failure modes |
| GUI | Dark tabbed UI: drive cards, scan filters/search/sort, biggest, apps-by-drive, diff, explain panel, clean/move dialogs | Smoke-tested (launches, stays alive); 4 GUI unit tests |
| Packaging | Single-file exe (icon, GUI+CLI dispatch), scheduled read-only snapshots, CI | Exe CLI + GUI smoke-verified; scheduler `-WhatIf` dry-run |

### Safety model (why this tool doesn't break PCs)
1. **Scanner is read-only** — it cannot delete or move anything, by construction.
2. **Cleaner is green-only + per-category** — no blanket deletes; yellow/red are never auto-touched; protected/system/program paths are refused in code (not just UI).
3. **Quarantine-first** — confirmed cleans move files to `./quarantine/` with undo instructions in `clean_log.jsonl`; permanent deletion needs explicit `--delete`.
4. **Mover prefers the safest method** — launcher-native first, reinstall over junction, junction only with launch-verification and automatic rollback; drivers/security/Office/engineering software are hard-blocked even if the AI asks.
5. **AI is advisory** — bounded context, validated JSON, blocklist enforced *after* the model replies; the model has no shell access and cannot approve its own plan.
6. **Official tools for system cleanup** — DISM/cleanmgr/powercfg instead of hand-deleting WinSxS/Windows.old/hiberfil.

### Real-machine findings (illustrative, from verification runs)
- 16.6 GB Docker virtual disk on E: — the single biggest file
- Ollama models stored **twice** (~26 GB of blob + `.studio_links` duplicates)
- 455 MB in C:'s Recycle Bin + 191 MB in E:'s — invisible to OS-drive-only tools
- Cyberpunk 2077 (62.2 GB) already on D: via Steam — no move needed

### Test coverage
63 unittest tests across scanner, cleaner safety rails, mover blocklist/fallback/rollback, AI manifest/validation/loop-cap, snapshots/diff, hardlink accounting, parallel biggest, launcher detection, and GUI smoke. Run: `python -m unittest discover -s tests -v`. CI (`.github/workflows/ci.yml`) runs the same suite on Windows.

### What was deliberately NOT built
- No registry cleaner (harmful — Reddit consensus, Microsoft guidance)
- No auto-delete scheduling (snapshots are read-only)
- No MFT-level parsing (speed-vs-safety trade-off; see limitations)
- No telemetry, accounts, hosting, or auto-updates

## Honest limitations
- **Not WizTree-fast.** WizTree reads the NTFS `$MFT` directly in one sequential pass (admin, NTFS-only, C-level parser). We walk directories with Python (`os.scandir` + per-file `stat`), so we're seconds-to-a-minute on big drives, not milliseconds. The trade-off is portability and safety — no low-level disk parsing, no admin needed to scan.
- Last-used dates aren't available from the registry, so "unused app" detection is heuristic (orphaned data = strong signal, but always review 🟡 items).
- Junction moves can't fix apps that hardcode paths in databases/configs — that's why launcher/reinstall moves are preferred and rollback exists.
- Some folders need admin rights; run as Administrator for a complete scan and for DISM/restore-point actions.
- The local AI is a reviewer, not a guarantee: a 4B model can miss registry keys or be over/under-cautious. It proposes; deterministic code disposes.
