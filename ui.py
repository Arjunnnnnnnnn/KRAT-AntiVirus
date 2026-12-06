"""Krat UI. All fonts are Consolas."""
import queue
import threading
import time
from pathlib import Path

import customtkinter as ctk
from tkinter import filedialog
from watchdog.observers import Observer

from . import config, quarantine
from .rules_engine import RulesEngine
from .watcher import ScanQueueHandler


class AntivirusApp(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title("Krat AntiVirus")
        self.geometry("820x600")
        self.minsize(700, 520)

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(3, weight=1)

        self.watching = False
        self.watcher = None
        self.watch_folder = config.DEFAULT_WATCH_FOLDER
        self.engine = RulesEngine()

        self.result_queue: "queue.Queue[dict]" = queue.Queue()
        self.scan_queue: "queue.Queue[Path]" = queue.Queue()

        self.build_ui()
        self.load_rules()
        self.after(100, self.drain_results)
        self.after(100, self.drain_scan_queue)

    def build_ui(self):
        header = ctk.CTkFrame(self, fg_color="transparent")
        header.grid(row=0, column=0, padx=16, pady=(16, 8), sticky="ew")

        ctk.CTkLabel(
            header, text="Krat AntiVirus",
            font=(config.FONT_FAMILY, 20, "bold"),
        ).pack(side="left")

        self.status_label = ctk.CTkLabel(
            header, text="Protection: OFF",
            text_color=config.COLOR_THREAT,
            font=(config.FONT_FAMILY, 13),
        )
        self.status_label.pack(side="right")

        btn_frame = ctk.CTkFrame(self, fg_color="transparent")
        btn_frame.grid(row=1, column=0, padx=16, pady=8, sticky="w")

        self.scan_btn = ctk.CTkButton(
            btn_frame, text="Scan File", command=self.pick_and_scan,
            width=120, height=32, font=(config.FONT_FAMILY, 12),
        )
        self.scan_btn.pack(side="left", padx=(0, 10))

        self.watch_btn = ctk.CTkButton(
            btn_frame, text="Start Monitor", command=self.toggle_watching,
            width=140, height=32, font=(config.FONT_FAMILY, 12),
            fg_color=config.COLOR_OK, hover_color=config.COLOR_OK_HOVER,
        )
        self.watch_btn.pack(side="left")

        folder_frame = ctk.CTkFrame(self, fg_color="transparent")
        folder_frame.grid(row=2, column=0, padx=16, pady=(0, 8), sticky="ew")

        ctk.CTkLabel(
            folder_frame, text="Watch Folder:",
            font=(config.FONT_FAMILY, 13),
        ).pack(side="left", padx=(0, 10))

        self.folder_label = ctk.CTkLabel(
            folder_frame, text=str(self.watch_folder),
            font=(config.FONT_FAMILY, 12),
            text_color=config.COLOR_MUTED,
        )
        self.folder_label.pack(side="left")

        self.browse_btn = ctk.CTkButton(
            folder_frame, text="Browse", command=self.change_folder,
            width=80, height=28, font=(config.FONT_FAMILY, 12),
            fg_color="gray30", hover_color="gray20",
        )
        self.browse_btn.pack(side="right")

        self.log_box = ctk.CTkTextbox(
            self, font=(config.FONT_FAMILY, 12),
            wrap="word", corner_radius=6,
        )
        self.log_box.grid(row=3, column=0, padx=16, pady=(8, 16), sticky="nsew")
        self.log_box.configure(state="disabled")
        self.log_box.tag_config("threat", foreground=config.COLOR_THREAT)
        self.log_box.tag_config("ok", foreground=config.COLOR_OK)

    def log(self, message, tag=None):
        stamp = time.strftime("%H:%M:%S")
        self.log_box.configure(state="normal")
        self.log_box.insert("end", f"[{stamp}] {message}\n", tag or ())
        self.log_box.see("end")
        self.log_box.configure(state="disabled")

    def load_rules(self):
        if self.engine.compile():
            self.log("YARA rules loaded.", "ok")
            self.log(f"Watching: {self.watch_folder}")
        else:
            self.log(f"Rules not loaded: {self.engine.load_error}", "threat")

    def scan_path(self, path: Path, *, allow_quarantine=True):
        def work():
            result = self.engine.scan(path)
            self.result_queue.put(
                {"result": result, "allow_quarantine": allow_quarantine}
            )
        threading.Thread(target=work, daemon=True).start()

    def drain_results(self):
        try:
            while True:
                payload = self.result_queue.get_nowait()
                self.handle_result(
                    payload["result"], payload["allow_quarantine"]
                )
        except queue.Empty:
            pass
        finally:
            self.after(100, self.drain_results)

    def handle_result(self, result, allow_quarantine):
        name = result.path.name

        if result.error:
            self.log(f"Skip {name}: {result.error}")
            return

        if not result.is_threat:
            self.log(f"Clean: {name}", "ok")
            return

        rules = ", ".join(result.matched_rules)
        self.log(f"THREAT: {name} matched [{rules}]", "threat")

        if not allow_quarantine:
            return

        try:
            new_path = quarantine.quarantine_file(result.path, result.matched_rules)
            self.log(f"Quarantined -> {new_path.name}", "threat")
        except OSError as exc:
            self.log(f"Quarantine failed for {name}: {exc}", "threat")

    def drain_scan_queue(self):
        try:
            while True:
                path = self.scan_queue.get_nowait()
                if path.exists():
                    self.scan_path(path)
        except queue.Empty:
            pass
        finally:
            self.after(100, self.drain_scan_queue)

    def pick_and_scan(self):
        path = filedialog.askopenfilename()
        if not path:
            return
        self.log(f"Scanning: {path}")
        self.scan_path(Path(path), allow_quarantine=False)

    def change_folder(self):
        if self.watching:
            self.log("Stop the monitor before changing the folder.", "threat")
            return
        new_folder = filedialog.askdirectory(initialdir=str(self.watch_folder))
        if new_folder:
            self.watch_folder = Path(new_folder)
            self.folder_label.configure(text=str(self.watch_folder))
            self.log(f"Watch folder: {self.watch_folder}")

    def toggle_watching(self):
        if not self.watching:
            self.start_watching()
        else:
            self.stop_watching()

    def start_watching(self):
        if not self.watch_folder.exists():
            self.log(f"Folder not found: {self.watch_folder}", "threat")
            return
        if not self.engine.ready:
            self.log("Cannot monitor without loaded rules.", "threat")
            return

        handler = ScanQueueHandler(self.scan_queue)
        self.watcher = Observer()
        self.watcher.schedule(
            handler, str(self.watch_folder), recursive=config.SCAN_RECURSIVE
        )
        self.watcher.start()

        self.watching = True
        self.watch_btn.configure(
            text="Stop Monitor",
            fg_color=config.COLOR_DANGER,
            hover_color=config.COLOR_DANGER_HOVER,
        )
        self.browse_btn.configure(state="disabled")
        self.status_label.configure(
            text="Protection: ON", text_color=config.COLOR_OK
        )
        self.log(f"Monitor started on {self.watch_folder}", "ok")

    def stop_watching(self):
        if self.watcher:
            self.watcher.stop()
            self.watcher.join()
            self.watcher = None
        self.watching = False
        self.watch_btn.configure(
            text="Start Monitor",
            fg_color=config.COLOR_OK,
            hover_color=config.COLOR_OK_HOVER,
        )
        self.browse_btn.configure(state="normal")
        self.status_label.configure(
            text="Protection: OFF", text_color=config.COLOR_THREAT
        )
        self.log("Monitor stopped.")

    def destroy(self):
        if self.watcher:
            self.watcher.stop()
            self.watcher.join()
        super().destroy()