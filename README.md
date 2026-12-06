# Krat AntiVirus

Krat is a lightweight, desktop-based endpoint monitor written in Python. It uses YARA to scan files for malicious patterns in real-time and quarantines detected threats.

I built this project to understand how antivirus engines actually work under the hood—moving beyond simple file hashing to behavior-based detection and signature matching.

## Features

- **Real-time Monitoring:** Uses `watchdog` to monitor a chosen directory (and its subdirectories) for new or modified files.
- **YARA Engine:** Compiles and runs custom `.yar` rules to detect malicious patterns (e.g., PowerShell download cradles, defense evasion commands).
- **Quarantine System:** Automatically moves detected threats to a secure `quarantine/` folder and logs the detection reason in a `.info` sidecar file.
- **Thread-Safe UI:** Built with CustomTkinter. File scanning runs on background worker threads, ensuring the UI never freezes during large file scans.
- **Self-Test Tool:** Includes a built-in testing script to verify detection rates and false positives.

## Architecture

The project is structured to separate the user interface, the monitoring service, and the detection engine:

```text
Krat/
├── run.py                 # Entry point
├── krat/
│   ├── config.py          # Global settings and paths
│   ├── quarantine.py      # File movement and metadata logging
│   ├── rules_engine.py    # YARA compilation and matching logic
│   ├── ui.py              # CustomTkinter desktop interface
│   └── watcher.py         # Watchdog filesystem event handler
├── rules/                 # Place .yar files here
└── tools/
    └── selftest.py        # Validation script (EICAR & benign testing)

### Validation Results
- **True Positive Test:** Successfully detected the EICAR standard test file and automatically moved it to the `quarantine/` directory with a metadata `.info` sidecar.
- **False Positive Test:** Scanned `[Number]` legitimate files (PDFs, text files, Python scripts) from a local corpus with `[0]` false positives.