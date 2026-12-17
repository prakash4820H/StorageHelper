# Launch drafts

Copy these posts into your own accounts. Post the release link and ask for false positives and misses.

Release: <https://github.com/prakash4820H/StorageHelper/releases/tag/v1.2.0>
Repo: <https://github.com/prakash4820H/StorageHelper>
SHA-256: `286c468f7bfc2be56aadd94c0c1e0ccee75bcbc17b65605610511829b0a2b661`

Note: the exe is unsigned until SignPath approves the project. Say so in posts. Do not hide SmartScreen warnings.

## r/Windows11

Title: I built a free, local Windows cleaner that never touches the registry and can undo every clean

Body:

I made StorageHelper, a free open-source Windows app with no ads, no telemetry, and no account.

Most cleaners try to scare you into deleting things. This one tries to be safe:

- No registry cleaning. Ever. It only reads uninstall keys to find apps.
- Quarantine first. Cleaned files stay undoable until you purge them.
- Only green (safe) items can be cleaned, one category at a time, after you approve it.
- Ghost folders tab: finds AppData folders left behind by uninstalled apps. It checks services, startup entries, shortcuts, tasks, running programs, and registry keys first, so folders still used by other software are kept. On my PC it found 39 ghost folders (1.1 GB) and kept 27 referenced folders.
- Recycle Bins on every drive, not just C:.
- Apps by drive: move plans with safety labels (Storage app, launcher-aware, reinstall, junction move with rollback).

Screenshots and details: https://github.com/prakash4820H/StorageHelper

Download v1.2.0: https://github.com/prakash4820H/StorageHelper/releases/tag/v1.2.0

The exe is unsigned for now (SignPath Foundation application pending), so SmartScreen may warn. Check the SHA-256 in the release:
286c468f7bfc2be56aadd94c0c1e0ccee75bcbc17b65605610511829b0a2b661

It is free and MIT licensed. Please try to break it: I want false positives, missed junk, and anything a move plan gets wrong. I will fix real bugs.

## r/software

Title: StorageHelper – free, open-source Windows disk cleaner with quarantine-first cleaning, ghost folder detection, and an app mover

Body:

I built a free Windows tool for people who do not trust cleaners.

What it does:
- Scans all drives for junk, duplicates, biggest files, and Recycle Bin contents.
- Cleans only green items, one approved category at a time. Everything goes to Quarantine first and can be restored byte-for-byte. Permanent delete is opt-in.
- Finds ghost AppData folders from uninstalled apps, without touching folders still referenced by services, startup items, shortcuts, tasks, or running programs.
- Moves apps between drives when possible: Microsoft Store apps, Steam/Epic games, uninstall+reinstall guidance, or a verified junction move with automatic rollback.
- No registry cleaner, no ads, no telemetry, no cloud. Optional AI planning uses your own local Ollama only.

Details and screenshots: https://github.com/prakash4820H/StorageHelper
Download v1.2.0: https://github.com/prakash4820H/StorageHelper/releases/tag/v1.2.0

The exe is unsigned while the free SignPath Foundation application is pending. SmartScreen may warn. SHA-256: 286c468f7bfc2be56aadd94c0c1e0ccee75bcbc17b65605610511829b0a2b661

Free and MIT licensed. Feedback wanted: false positives, missed junk, bad move plans, confusing UI.

## r/privacy

Title: A local-only Windows storage cleaner: no telemetry, no accounts, no ads, open source

Body:

I made StorageHelper because most Windows cleaners want an account, show ads, or send data home.

Privacy properties:
- No telemetry, analytics, accounts, or cloud calls.
- The only possible network call is to your own local Ollama server if you choose to use the optional AI planner.
- Open source (MIT), so you can audit it. Actions are logged locally (`clean_log.jsonl`, `ai_log.jsonl`).
- Cleans are quarantine-first and undoable.
- No registry cleaning.

It also finds ghost AppData folders left by uninstalled apps and checks services, startup entries, shortcuts, tasks, and registry keys before offering a folder.

Repo and screenshots: https://github.com/prakash4820H/StorageHelper
Release v1.2.0: https://github.com/prakash4820H/StorageHelper/releases/tag/v1.2.0

The exe is unsigned for now (SignPath Foundation application pending), so SmartScreen may warn. SHA-256: 286c468f7bfc2be56aadd94c0c1e0ccee75bcbc17b65605610511829b0a2b661

If you find any unexpected network call or data collection, please tell me.

## Hacker News (Show HN)

Title: Show HN: StorageHelper – local Windows cleaner with quarantine-first deletes

First comment:

I built StorageHelper, a free MIT-licensed Windows storage tool.

Design choices:
- Safety over speed. It walks directories in Python instead of parsing the NTFS MFT. WizTree is much faster; this tool focuses on safe cleanup and undo.
- Cleaned files go to Quarantine by default and can be restored byte-identically. Only green items are eligible, one category at a time with approval.
- No registry cleaning, no telemetry, no ads. Optional local AI uses your own Ollama.
- Ghost folders: finds AppData leftovers from uninstalled apps, but keeps folders referenced by services, startup entries, shortcuts, scheduled tasks, running programs, or the registry.
- App mover: Store apps, Steam/Epic manifests, reinstall guidance, or a byte-verified junction move with rollback.

Repo: https://github.com/prakash4820H/StorageHelper
Release: https://github.com/prakash4820H/StorageHelper/releases/tag/v1.2.0

The exe is unsigned while a SignPath Foundation application is pending. SHA-256: 286c468f7bfc2be56aadd94c0c1e0ccee75bcbc17b65605610511829b0a2b661

I would like false positives, missed junk, bad move plans, and code review.

## AlternativeTo

Submit at <https://alternativeto.net/manage/new/>:

- Name: StorageHelper
- Homepage: https://github.com/prakash4820H/StorageHelper
- License: Free, Open Source (MIT)
- Platforms: Windows
- Categories: Disk Cleanup, Storage Management, Duplicate File Finder
- Description: The safest Windows storage cleaner: undo-first, no registry cleaning, no ads, local only. Scans all drives, quarantines cleans by default, finds ghost AppData folders, and moves apps between drives when safe.
- Alternatives to list: CCleaner, BleachBit, WizTree, TreeSize, WinDirStat, SpaceSniffer.

## After posting

- Reply to every technical question.
- Ask for the exact path, scan output, or plan when someone reports a false positive or missed junk.
- Open a GitHub issue for each real bug and fix it.
- Do not use multiple accounts or ask friends to upvote.
