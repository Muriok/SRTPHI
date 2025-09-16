# SRTPHI.py
# SRTPHI - System Retracker Pre Hash Intelligence (desktop GUI)
# Simple, robust single-file implementation (Tkinter). Save as SRTPHI.py

import os
import sys
import time
import threading
import hashlib
import random
import platform
import queue

try:
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox
except Exception as e:
    print("Tkinter import failed. On Linux install python3-tk. Error:", e)
    sys.exit(1)

# Try optional watchdog (live monitoring). Not required.
try:
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler
    WATCHDOG_AVAILABLE = True
except Exception:
    WATCHDOG_AVAILABLE = False

# ----------------- Configuration / heuristics -----------------
SUSPICIOUS_EXTS = {'.exe', '.dll', '.bat', '.cmd', '.ps1', '.scr', '.jar'}
SUSPICIOUS_KEYWORDS = {'payload', 'dropper', 'malware', 'crack', 'keygen', 'inject', 'patch', 'hack'}
SKIP_FOLDER_NAMES = {'Pictures', 'DCIM', 'Download', 'Downloads', 'Documents', 'Videos', 'Music'}
RECENT_HOURS = 72
SIMULATED_OUTCOMES = [
    "Installed hidden miner and caused high CPU usage",
    "Exfiltrated personal files to an unknown remote server",
    "Modified autorun/startup entries to persist on reboot",
    "Dropped a stealthy backdoor and opened a connection",
    "Corrupted application files leading to crashes",
    "Injected unauthorized ads and trackers",
    "Nothing harmful found (likely safe file)"
]

# ----------------- Utility functions -----------------
def compute_sha256(path, chunk_size=8192):
    try:
        h = hashlib.sha256()
        with open(path, 'rb') as f:
            while True:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return None

def is_hidden_file(path):
    name = os.path.basename(path)
    if name.startswith('.'):
        return True
    if platform.system() == 'Windows':
        try:
            import ctypes
            attrs = ctypes.windll.kernel32.GetFileAttributesW(str(path))
            if attrs != -1 and (attrs & 0x02):
                return True
        except Exception:
            pass
    return False

def filename_has_keyword(name):
    low = name.lower()
    for k in SUSPICIOUS_KEYWORDS:
        if k in low:
            return True
    return False

def path_contains_skip(dirpath):
    # crude skip check by folder name
    try:
        parts = set(os.path.normpath(dirpath).split(os.sep))
        return any(skip in parts for skip in SKIP_FOLDER_NAMES)
    except Exception:
        return False

# ----------------- Heuristics / scoring -----------------
def file_score(path):
    score = 0
    reasons = []
    name = os.path.basename(path).lower()
    _, ext = os.path.splitext(name)

    if ext in SUSPICIOUS_EXTS:
        score += 3
        reasons.append('suspicious extension ' + (ext or '<none>'))

    if filename_has_keyword(name):
        score += 4
        reasons.append('suspicious keyword in filename')

    try:
        mtime = os.path.getmtime(path)
        age_hours = (time.time() - mtime) / 3600.0
        if age_hours <= RECENT_HOURS:
            score += 2
            reasons.append('recently modified/created')
    except Exception:
        age_hours = 99999

    if is_hidden_file(path):
        score += 1
        reasons.append('hidden file')

    try:
        size = os.path.getsize(path)
        if size < 1024 and ext in SUSPICIOUS_EXTS:
            score += 1
            reasons.append('tiny executable')
    except Exception:
        pass

    return score, age_hours, reasons

def simulated_vm_outcome(path, score):
    if score >= 7:
        level = 'CRITICAL'
    elif score >= 4:
        level = 'WARNING'
    else:
        level = 'NOTICE'

    h = compute_sha256(path)
    if h:
        idx = int(h[:8], 16) % len(SIMULATED_OUTCOMES)
    else:
        idx = random.randrange(len(SIMULATED_OUTCOMES))

    outcome = SIMULATED_OUTCOMES[idx]
    report_text = (
        "Threat level: {lvl}\n"
        "File: {name}\n"
        "Path: {path}\n\n"
        "Predicted behavior (simulated - DO NOT RUN): {out}\n\n"
        "Score: {score}\n"
    ).format(lvl=level, name=os.path.basename(path), path=path, out=outcome, score=score)
    return report_text, level

# ----------------- Scanner core -----------------
def scan_folder(root, progress_callback=None, stop_event=None):
    flagged = []
    total = 0
    for dirpath, dirnames, filenames in os.walk(root):
        if stop_event and stop_event.is_set():
            break
        if path_contains_skip(dirpath):
            continue
        for fname in filenames:
            total += 1
            path = os.path.join(dirpath, fname)
            try:
                score, age_hours, reasons = file_score(path)
                if score > 0:
                    flagged.append({'path': path, 'score': score, 'age_hours': age_hours, 'reasons': reasons})
            except Exception:
                pass
            if progress_callback and total % 50 == 0:
                progress_callback(total)
    flagged.sort(key=lambda x: x['score'], reverse=True)
    return flagged

# ----------------- Watchdog event handler (optional) -----------------
if WATCHDOG_AVAILABLE:
    class SimpleEventHandler(FileSystemEventHandler):
        def __init__(self, app_queue):
            self.app_queue = app_queue
        def on_created(self, event):
            if event.is_directory:
                return
            try:
                score, age, reasons = file_score(event.src_path)
                if score > 0:
                    self.app_queue.put({'type': 'new', 'item': {'path': event.src_path, 'score': score, 'age_hours': age, 'reasons': reasons}})
            except Exception:
                pass

# ----------------- Tkinter GUI -----------------
class SRTPHIApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("SRTPHI - System Retracker Pre Hash Intelligence")
        self.geometry("1000x600")
        self.selected_folder = tk.StringVar(value=os.path.expanduser("~"))
        self.flagged = []
        self.scan_thread = None
        self.stop_scan = threading.Event()
        self.monitoring = False
        self.observer = None
        self.queue = queue.Queue()
        self._build_ui()
        self.after(200, self._process_queue)

    def _build_ui(self):
        top = ttk.Frame(self)
        top.pack(fill='x', padx=8, pady=8)
        ttk.Label(top, text="Selected folder / drive:").pack(side='left')
        entry = ttk.Entry(top, textvariable=self.selected_folder, width=70)
        entry.pack(side='left', padx=6)
        ttk.Button(top, text="Browse", command=self._browse).pack(side='left')
        ttk.Button(top, text="Scan Now", command=self._on_scan).pack(side='left', padx=6)
        self.monitor_btn = ttk.Button(top, text="Start Monitor", command=self._toggle_monitor)
        self.monitor_btn.pack(side='left')

        self.status_var = tk.StringVar(value="Ready")
        ttk.Label(self, textvariable=self.status_var).pack(fill='x', padx=8)

        panemain = ttk.PanedWindow(self, orient='horizontal')
        panemain.pack(fill='both', expand=True, padx=8, pady=8)

        left = ttk.Frame(panemain)
        panemain.add(left, weight=1)
        ttk.Label(left, text="Flagged files (click to view report)").pack(anchor='w')
        self.listbox = tk.Listbox(left)
        self.listbox.pack(fill='both', expand=True, padx=4, pady=4)
        self.listbox.bind('<<ListboxSelect>>', self._on_select)

        right = ttk.Frame(panemain)
        panemain.add(right, weight=1)
        ttk.Label(right, text="Simulated VM Report").pack(anchor='w')
        self.txt = tk.Text(right, wrap='word')
        self.txt.pack(fill='both', expand=True, padx=4, pady=4)

        bottom = ttk.Frame(self)
        bottom.pack(fill='x', padx=8, pady=8)
        ttk.Button(bottom, text="Export Report (TXT)", command=self._export).pack(side='left')
        ttk.Button(bottom, text="Clear", command=self._clear).pack(side='left', padx=6)
        ttk.Button(bottom, text="About", command=self._about).pack(side='right')

    def _browse(self):
        folder = filedialog.askdirectory()
        if folder:
            self.selected_folder.set(folder)

    def _on_scan(self):
        folder = self.selected_folder.get()
        if not folder or not os.path.exists(folder):
            messagebox.showerror("Error", "Please select a valid folder/drive.")
            return
        if self.scan_thread and self.scan_thread.is_alive():
            messagebox.showinfo("Scan running", "A scan is already running.")
            return
        self.listbox.delete(0, tk.END)
        self.txt.delete('1.0', tk.END)
        self.flagged = []
        self.stop_scan.clear()
        self.status_var.set("Scanning...")
        self.scan_thread = threading.Thread(target=self._scan_thread, args=(folder,))
        self.scan_thread.daemon = True
        self.scan_thread.start()

    def _scan_thread(self, folder):
        try:
            def progress(count):
                self.queue.put({'type': 'progress', 'count': count})
            results = scan_folder(folder, progress_callback=progress, stop_event=self.stop_scan)
            self.queue.put({'type': 'scan_done', 'results': results})
        except Exception as e:
            self.queue.put({'type': 'error', 'message': str(e)})

    def _toggle_monitor(self):
        if not WATCHDOG_AVAILABLE:
            messagebox.showwarning("Watchdog missing", "Live monitoring requires 'watchdog' (pip install watchdog).")
            return
        if self.monitoring:
            self._stop_monitor()
        else:
            folder = self.selected_folder.get()
            if not folder or not os.path.exists(folder):
                messagebox.showerror("Error", "Select a valid folder to monitor.")
                return
            self._start_monitor(folder)

    def _start_monitor(self, folder):
        self.monitoring = True
        self.monitor_btn.config(text="Stop Monitor")
        self.status_var.set("Monitoring...")
        try:
            event_handler = SimpleEventHandler(self.queue)
            self.observer = Observer()
            self.observer.schedule(event_handler, folder, recursive=True)
            self.observer.start()
        except Exception as e:
            messagebox.showerror("Monitor error", str(e))
            self.monitoring = False
            self.monitor_btn.config(text="Start Monitor")

    def _stop_monitor(self):
        if self.observer:
            try:
                self.observer.stop()
                self.observer.join(timeout=2)
            except Exception:
                pass
        self.monitoring = False
        self.monitor_btn.config(text="Start Monitor")
        self.status_var.set("Ready")

    def _on_select(self, event):
        sel = self.listbox.curselection()
        if not sel:
            return
        idx = sel[0]
        item = self.flagged[idx]
        report_text, level = simulated_vm_outcome(item['path'], item['score'])
        reasons = item.get('reasons', [])
        extra = "Reasons: " + (", ".join(reasons) if reasons else "none")
        full = report_text + "\n" + extra + "\n\nRecommendation: Do NOT run this file on your main system. Verify hash or test in a VM."
        self.txt.delete('1.0', tk.END)
        self.txt.insert(tk.END, full)

    def _export(self):
        if not self.flagged:
            messagebox.showinfo("No data", "No flagged items to export.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".txt", filetypes=[("Text", "*.txt")])
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                for item in self.flagged:
                    report_text, level = simulated_vm_outcome(item['path'], item['score'])
                    f.write(report_text + "\n")
                    f.write("Reasons: " + ", ".join(item.get('reasons', [])) + "\n")
                    f.write("---\n")
            messagebox.showinfo("Saved", "Report saved to: " + path)
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def _clear(self):
        self.listbox.delete(0, tk.END)
        self.txt.delete('1.0', tk.END)
        self.flagged = []
        self.status_var.set("Ready")

    def _about(self):
        messagebox.showinfo("About SRTPHI", "SRTPHI - System Retracker Pre Hash Intelligence\nSafe, educational scanner. Does not modify files.")

    def _process_queue(self):
        try:
            while True:
                msg = self.queue.get_nowait()
                t = msg.get('type')
                if t == 'progress':
                    self.status_var.set("Scanning... files seen: {}".format(msg.get('count')))
                elif t == 'scan_done':
                    results = msg.get('results', [])
                    self.flagged = results
                    self.listbox.delete(0, tk.END)
                    for item in results:
                        lvl = "NOTICE"
                        if item['score'] >= 7:
                            lvl = "CRITICAL"
                        elif item['score'] >= 4:
                            lvl = "WARNING"
                        self.listbox.insert(tk.END, "[{}] {} ({})".format(lvl, os.path.basename(item['path']), item['score']))
                    self.status_var.set("Scan complete. {} flagged.".format(len(results)))
                elif t == 'error':
                    messagebox.showerror("Error", msg.get('message'))
                    self.status_var.set("Error occurred")
                elif t == 'new':  # from monitor
                    new_item = msg.get('item')
                    if new_item:
                        # avoid duplicates
                        if not any(f['path'] == new_item['path'] for f in self.flagged):
                            self.flagged.insert(0, new_item)
                            lvl = "NOTICE"
                            if new_item['score'] >= 7:
                                lvl = "CRITICAL"
                            elif new_item['score'] >= 4:
                                lvl = "WARNING"
                            self.listbox.insert(0, "[{}] {} ({})".format(lvl, os.path.basename(new_item['path']), new_item['score']))
                            self.status_var.set("New suspicious file detected")
                else:
                    pass
        except queue.Empty:
            pass
        self.after(200, self._process_queue)

# ----------------- main -----------------
def main():
    app = SRTPHIApp()
    app.mainloop()

if __name__ == "__main__":
    main()