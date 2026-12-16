# StorageHelper Privacy

StorageHelper runs on your computer. It does not have accounts, ads, or telemetry.

- **No data leaves your computer by default.** Scans, reports, duplicates, cleaning, and moves run locally.
- **Optional AI only.** If you run the optional AI plan or summary, StorageHelper sends a small manifest or summary to your own local Ollama server (`localhost`). It does not send file contents.
- **No cloud upload.** HTML and CSV reports are files on your disk. They are never uploaded.
- **Logs stay local.** `clean_log.jsonl`, `ai_log.jsonl`, and snapshots stay where you save them.
- **No registry cleaning.** StorageHelper only reads uninstall entries in the registry.
- **Cloud files are not downloaded.** Online-only OneDrive/cloud placeholders are detected by metadata and skipped for hashing and cleaning.

You can delete your logs, snapshots, and the quarantine folder at any time.
