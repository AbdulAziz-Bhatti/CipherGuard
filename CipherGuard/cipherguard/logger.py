"""
logger.py
---------
Centralized event logger for CipherGuard.
Every encryption, decryption, key exchange, and signature event
gets timestamped and written to:
  1) logs/cipherguard.log   (persistent file, for the project report)
  2) an in-memory list      (consumed live by the Tkinter GUI)

Also implements simple start/pause/stop simulation state, since the
SRS explicitly asks for "Simulation Controls and Logging".
"""

import logging
import os
import threading
from datetime import datetime

LOG_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "logs")
os.makedirs(LOG_DIR, exist_ok=True)
LOG_FILE = os.path.join(LOG_DIR, "cipherguard.log")

_file_logger = logging.getLogger("cipherguard")
_file_logger.setLevel(logging.INFO)
if not _file_logger.handlers:
    fh = logging.FileHandler(LOG_FILE)
    fh.setFormatter(logging.Formatter("%(asctime)s | %(message)s"))
    _file_logger.addHandler(fh)


class SimulationState:
    """Tracks start/pause/stop state shared across all modules."""
    def __init__(self):
        self._lock = threading.Lock()
        self.running = False
        self.paused = False

    def start(self):
        with self._lock:
            self.running = True
            self.paused = False

    def pause(self):
        with self._lock:
            self.paused = True

    def resume(self):
        with self._lock:
            self.paused = False

    def stop(self):
        with self._lock:
            self.running = False
            self.paused = False

    def is_blocked(self):
        """Returns True if events should NOT be processed right now."""
        with self._lock:
            return (not self.running) or self.paused


sim_state = SimulationState()

# in-memory ring buffer the GUI polls
_event_buffer = []
_buffer_lock = threading.Lock()
MAX_EVENTS = 2000


def log_event(category: str, message: str):
    """Log one event. category examples: EMAIL, VPN, SIGNATURE, KEYGEN, SYSTEM."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{category}] {message}"
    _file_logger.info(line)
    with _buffer_lock:
        _event_buffer.append(f"{timestamp} | {line}")
        if len(_event_buffer) > MAX_EVENTS:
            del _event_buffer[0]


def get_new_events(last_index: int):
    """Return (events_since_last_index, new_last_index) — used by GUI polling."""
    with _buffer_lock:
        events = _event_buffer[last_index:]
        return events, len(_event_buffer)


def get_all_events():
    with _buffer_lock:
        return list(_event_buffer)


def clear_events():
    with _buffer_lock:
        _event_buffer.clear()
