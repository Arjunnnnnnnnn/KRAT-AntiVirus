"""Filesystem monitoring."""
import queue
from pathlib import Path

from watchdog.events import FileSystemEventHandler


class ScanQueueHandler(FileSystemEventHandler):
    def __init__(self, work_queue: "queue.Queue[Path]"):
        super().__init__()
        self.work_queue = work_queue

    def _enqueue(self, path: str):
        self.work_queue.put(Path(path))

    def on_created(self, event):
        if not event.is_directory:
            self._enqueue(event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self._enqueue(event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self._enqueue(event.dest_path)