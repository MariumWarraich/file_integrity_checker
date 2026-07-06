# File Integrity Checker & Hash Generator / Verifier (Educational Security Tool)

A Python + Tkinter desktop app that combines two classic infosec mini-projects
into one GUI:

1. **Hash Generator & Verifier** - compute MD5, SHA-1, and SHA-256 for any
   file and verify it against a known-good hash.
2. **File Integrity Checker** - take a "baseline" snapshot (SHA-256 hash) of
   every file in a folder (or a single file), then re-check later to detect
   new, modified, or missing files. This is a lightweight, well-known
   technique used for tamper / malware detection (similar in spirit to
   tools like Tripwire).

## Features
- Generate MD5 / SHA-1 / SHA-256 hashes for any file
- Verify a file against a hash you provide (paste a hash you were given
  and confirm the file matches)
- Create an integrity baseline for a file or an entire folder (recursive)
- Re-check later and get a clear report: UNCHANGED / MODIFIED / NEW FILE / MISSING
- Runs hashing in a background thread so the GUI never freezes on large folders
- **No database to install or manage.** The baseline is stored in a single
  plain JSON file (`baseline.json`) created automatically the first time
  you use the tool, right next to the script. Nothing to configure.

## Requirements
- Python 3.8+ (Tkinter ships with standard Python installers on
  Windows/macOS; on Linux: `sudo apt install python3-tk`)
- No third-party packages - only `hashlib`, `os`, `json`, `threading`,
  `tkinter` from the standard library.

## How to run in Visual Studio / VS Code
1. Open this folder in Visual Studio (File -> Open -> Folder) or VS Code.
2. Select a Python 3.8+ interpreter.
3. Open `file_integrity_checker.py` and press **Run** (`F5` / `Ctrl+F5`).
   - No `pip install` needed.
4. Use the **Hash Generator / Verifier** tab to hash a single file, or the
   **File Integrity Checker** tab to baseline and monitor a folder.

## Typical workflow
1. Go to the "File Integrity Checker" tab.
2. Click "Choose Folder..." and select a folder you want to protect
   (e.g. a project folder, a `Downloads` directory, or a folder of
   config files).
3. Click "Create / Update Baseline" - this hashes every file and stores
   the results in `baseline.json`.
4. Later (after some time, or after suspecting tampering), select the same
   folder and click "Check Against Baseline". You'll see a per-file report:
   - **UNCHANGED** (green) - hash matches, file untouched
   - **MODIFIED** (red) - hash differs, file content changed
   - **NEW FILE** (blue) - file wasn't in the original baseline
   - **MISSING** (orange) - file was in the baseline but no longer exists

## Project Structure
```
project2_file_integrity_checker/
 |- file_integrity_checker.py   # single-file app: hashing engine + Tkinter GUI
 |- README.md
 |- baseline.json                # created automatically on first use (not included)
```

## Notes
- Hashing is done in 64 KB chunks so even very large files won't consume
  excessive memory.
- SHA-256 is used for the integrity baseline (MD5/SHA-1 are also available
  in the Hash Generator tab for learning/legacy-compatibility purposes,
  but SHA-256 is recommended for real integrity checking since MD5 and
  SHA-1 have known collision weaknesses).
