"""
File Integrity Checker & Hash Generator / Verifier
====================================================
An educational, defensive information-security tool combining two common
mini-projects:

1. Hash Generator & Verifier
   - Generate MD5 / SHA-1 / SHA-256 for any file
   - Verify a file against a hash you provide

2. File Integrity Checker
   - Take a "baseline" snapshot of a file or folder (stores each file's
     SHA-256 hash)
   - Re-check later to detect added, removed, or MODIFIED files
   - Useful as a lightweight malware / tamper detection tool

Storage
-------
No external database is used or needs to be managed. The baseline is
stored in a single human-readable JSON file (`baseline.json`) written next
to the app the first time you create a baseline. It is created
automatically at runtime - there is nothing to install or configure.

Only the standard library is used: hashlib, os, json, threading, tkinter.
"""

import os
import json
import hashlib
import threading
from datetime import datetime

import tkinter as tk
from tkinter import ttk, filedialog, messagebox

BASELINE_FILE = "baseline.json"
CHUNK_SIZE = 65536  # 64 KB chunks for memory-efficient hashing


# --------------------------------------------------------------------------
# Core hashing helpers (no GUI dependency - reusable / testable)
# --------------------------------------------------------------------------
def hash_file(path, algo="sha256"):
    """Return the hex digest of a file using the given algorithm."""
    h = hashlib.new(algo)
    with open(path, "rb") as f:
        while True:
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def hash_all_algorithms(path):
    """Return a dict of md5/sha1/sha256 hashes for a single file."""
    return {
        "md5": hash_file(path, "md5"),
        "sha1": hash_file(path, "sha1"),
        "sha256": hash_file(path, "sha256"),
    }


def walk_files(folder):
    """Yield absolute file paths under a folder (recursive)."""
    for root, _dirs, files in os.walk(folder):
        for name in files:
            yield os.path.join(root, name)


def load_baseline(path=BASELINE_FILE):
    if not os.path.exists(path):
        return {}
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def save_baseline(data, path=BASELINE_FILE):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


# --------------------------------------------------------------------------
# GUI
# --------------------------------------------------------------------------
class IntegrityCheckerGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("File Integrity Checker & Hash Tool - Educational Security Tool")
        self.root.geometry("760x600")
        self.root.minsize(700, 560)

        self.baseline_path_var = tk.StringVar(value=os.path.abspath(BASELINE_FILE))

        notebook = ttk.Notebook(root)
        notebook.pack(fill="both", expand=True, padx=8, pady=8)

        self.hash_tab = ttk.Frame(notebook)
        self.integrity_tab = ttk.Frame(notebook)
        notebook.add(self.hash_tab, text="Hash Generator / Verifier")
        notebook.add(self.integrity_tab, text="File Integrity Checker")

        self._build_hash_tab()
        self._build_integrity_tab()

    # ---------------------------------------------------- Hash Tab -----
    def _build_hash_tab(self):
        pad = {"padx": 8, "pady": 6}
        frame = self.hash_tab

        file_frame = ttk.Frame(frame)
        file_frame.pack(fill="x", **pad)
        self.hash_file_var = tk.StringVar()
        ttk.Entry(file_frame, textvariable=self.hash_file_var, width=70).pack(side="left", fill="x", expand=True)
        ttk.Button(file_frame, text="Browse...", command=self._choose_hash_file).pack(side="left", padx=6)

        ttk.Button(frame, text="Generate Hashes", command=self._generate_hashes).pack(anchor="w", padx=8, pady=(0, 6))

        result_frame = ttk.LabelFrame(frame, text="Generated Hashes")
        result_frame.pack(fill="x", padx=8, pady=6)

        self.md5_var = tk.StringVar()
        self.sha1_var = tk.StringVar()
        self.sha256_var = tk.StringVar()
        for label, var in (("MD5:", self.md5_var), ("SHA-1:", self.sha1_var), ("SHA-256:", self.sha256_var)):
            row = ttk.Frame(result_frame)
            row.pack(fill="x", padx=6, pady=3)
            ttk.Label(row, text=label, width=8).pack(side="left")
            entry = ttk.Entry(row, textvariable=var, state="readonly")
            entry.pack(side="left", fill="x", expand=True)

        verify_frame = ttk.LabelFrame(frame, text="Verify Against a Known Hash")
        verify_frame.pack(fill="x", padx=8, pady=10)

        self.verify_hash_var = tk.StringVar()
        row = ttk.Frame(verify_frame)
        row.pack(fill="x", padx=6, pady=6)
        ttk.Label(row, text="Expected hash:").pack(side="left")
        ttk.Entry(row, textvariable=self.verify_hash_var).pack(side="left", fill="x", expand=True, padx=6)
        ttk.Button(verify_frame, text="Verify", command=self._verify_hash).pack(anchor="w", padx=6, pady=(0, 6))

        self.verify_result_var = tk.StringVar(value="")
        ttk.Label(verify_frame, textvariable=self.verify_result_var, font=("Segoe UI", 10, "bold")).pack(
            anchor="w", padx=6, pady=(0, 6)
        )

    def _choose_hash_file(self):
        path = filedialog.askopenfilename(title="Select a file to hash")
        if path:
            self.hash_file_var.set(path)

    def _generate_hashes(self):
        path = self.hash_file_var.get().strip()
        if not path or not os.path.isfile(path):
            messagebox.showerror("Error", "Please select a valid file.")
            return
        try:
            hashes = hash_all_algorithms(path)
        except Exception as e:
            messagebox.showerror("Error", f"Could not hash file:\n{e}")
            return
        self.md5_var.set(hashes["md5"])
        self.sha1_var.set(hashes["sha1"])
        self.sha256_var.set(hashes["sha256"])
        self.verify_result_var.set("")

    def _verify_hash(self):
        expected = self.verify_hash_var.get().strip().lower()
        if not expected:
            messagebox.showerror("Error", "Enter a hash to verify against.")
            return
        candidates = {self.md5_var.get().lower(), self.sha1_var.get().lower(), self.sha256_var.get().lower()}
        candidates.discard("")
        if not candidates:
            messagebox.showerror("Error", "Generate hashes for a file first.")
            return
        if expected in candidates:
            self.verify_result_var.set("MATCH - file integrity confirmed.")
        else:
            self.verify_result_var.set("NO MATCH - file may have been modified or hash is wrong.")

    # ------------------------------------------------ Integrity Tab -----
    def _build_integrity_tab(self):
        pad = {"padx": 8, "pady": 6}
        frame = self.integrity_tab

        target_frame = ttk.Frame(frame)
        target_frame.pack(fill="x", **pad)
        self.target_path_var = tk.StringVar()
        ttk.Entry(target_frame, textvariable=self.target_path_var, width=60).pack(side="left", fill="x", expand=True)
        ttk.Button(target_frame, text="Choose Folder...", command=self._choose_folder).pack(side="left", padx=4)
        ttk.Button(target_frame, text="Choose File...", command=self._choose_file).pack(side="left", padx=4)

        btn_frame = ttk.Frame(frame)
        btn_frame.pack(fill="x", **pad)
        ttk.Button(btn_frame, text="Create / Update Baseline", command=self._create_baseline).pack(side="left")
        ttk.Button(btn_frame, text="Check Against Baseline", command=self._check_baseline).pack(side="left", padx=6)

        info_frame = ttk.Frame(frame)
        info_frame.pack(fill="x", padx=8)
        ttk.Label(info_frame, text="Baseline file (auto-created, no DB setup needed):").pack(side="left")
        ttk.Label(info_frame, textvariable=self.baseline_path_var, foreground="#555").pack(side="left", padx=4)

        self.status_var = tk.StringVar(value="Idle")
        ttk.Label(frame, textvariable=self.status_var, foreground="#333").pack(anchor="w", padx=8, pady=(6, 0))

        columns = ("path", "status")
        self.tree = ttk.Treeview(frame, columns=columns, show="headings", height=16)
        self.tree.heading("path", text="File")
        self.tree.heading("status", text="Status")
        self.tree.column("path", width=520, anchor="w")
        self.tree.column("status", width=140, anchor="center")
        self.tree.pack(fill="both", expand=True, padx=8, pady=6)

        self.tree.tag_configure("unchanged", foreground="#2a2")
        self.tree.tag_configure("modified", foreground="#c33")
        self.tree.tag_configure("new", foreground="#36c")
        self.tree.tag_configure("missing", foreground="#c60")

    def _choose_folder(self):
        path = filedialog.askdirectory(title="Select a folder to protect / check")
        if path:
            self.target_path_var.set(path)

    def _choose_file(self):
        path = filedialog.askopenfilename(title="Select a file to protect / check")
        if path:
            self.target_path_var.set(path)

    def _collect_target_files(self, target):
        if os.path.isdir(target):
            return list(walk_files(target))
        elif os.path.isfile(target):
            return [target]
        return []

    def _create_baseline(self):
        target = self.target_path_var.get().strip()
        if not target or not os.path.exists(target):
            messagebox.showerror("Error", "Choose a valid file or folder first.")
            return

        files = self._collect_target_files(target)
        if not files:
            messagebox.showinfo("No Files", "No files found at that location.")
            return

        self.status_var.set(f"Hashing {len(files)} file(s)...")
        self.tree.delete(*self.tree.get_children())

        def worker():
            baseline = load_baseline()
            entry = {
                "target": os.path.abspath(target),
                "created": datetime.now().isoformat(timespec="seconds"),
                "files": {},
            }
            for path in files:
                try:
                    entry["files"][os.path.abspath(path)] = hash_file(path, "sha256")
                except Exception:
                    continue
            baseline[os.path.abspath(target)] = entry
            save_baseline(baseline)

            def done():
                self.status_var.set(
                    f"Baseline saved for {len(entry['files'])} file(s) under: {target}"
                )
                for path in entry["files"]:
                    self.tree.insert("", "end", values=(path, "BASELINED"), tags=("unchanged",))

            self.root.after(0, done)

        threading.Thread(target=worker, daemon=True).start()

    def _check_baseline(self):
        target = self.target_path_var.get().strip()
        if not target or not os.path.exists(target):
            messagebox.showerror("Error", "Choose a valid file or folder first.")
            return

        baseline = load_baseline()
        key = os.path.abspath(target)
        if key not in baseline:
            messagebox.showwarning(
                "No Baseline",
                "No baseline found for this target. Click 'Create / Update Baseline' first."
            )
            return

        self.tree.delete(*self.tree.get_children())
        self.status_var.set("Checking files against baseline...")

        def worker():
            old_files = baseline[key]["files"]
            current_files = {os.path.abspath(p) for p in self._collect_target_files(target)}
            old_paths = set(old_files.keys())

            unchanged = modified = new = missing = 0
            rows = []

            for path in sorted(current_files | old_paths):
                if path in current_files and path in old_paths:
                    try:
                        current_hash = hash_file(path, "sha256")
                    except Exception:
                        current_hash = None
                    if current_hash == old_files[path]:
                        rows.append((path, "UNCHANGED", "unchanged"))
                        unchanged += 1
                    else:
                        rows.append((path, "MODIFIED", "modified"))
                        modified += 1
                elif path in current_files and path not in old_paths:
                    rows.append((path, "NEW FILE", "new"))
                    new += 1
                elif path in old_paths and path not in current_files:
                    rows.append((path, "MISSING", "missing"))
                    missing += 1

            def done():
                for path, status, tag in rows:
                    self.tree.insert("", "end", values=(path, status), tags=(tag,))
                self.status_var.set(
                    f"Check complete: {unchanged} unchanged, {modified} modified, "
                    f"{new} new, {missing} missing."
                )
                if modified or missing:
                    messagebox.showwarning(
                        "Integrity Alert",
                        f"Changes detected!\nModified: {modified}   Missing: {missing}\n"
                        "Review the table for details."
                    )

            self.root.after(0, done)

        threading.Thread(target=worker, daemon=True).start()


def main():
    root = tk.Tk()
    try:
        style = ttk.Style()
        if "vista" in style.theme_names():
            style.theme_use("vista")
        elif "clam" in style.theme_names():
            style.theme_use("clam")
    except Exception:
        pass
    app = IntegrityCheckerGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
