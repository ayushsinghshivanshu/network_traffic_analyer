"""Local live packet capture using the operating system's tcpdump utility.

Capture is passive and writes a classic PCAP file for the existing analysis engine.
Only one capture can run per Flask process at a time.
"""
import os
import re
import signal
import subprocess
import tempfile
import threading
import time
import uuid
from pathlib import Path

from werkzeug.datastructures import FileStorage


class CaptureError(RuntimeError):
    pass


class LiveCapture:
    def __init__(self, store):
        self.store = store
        self._lock = threading.RLock()
        self._process = None
        self._path = None
        self._log = None
        self._interface = None
        self._started = None
        self._session = None

    @staticmethod
    def _tcpdump():
        import shutil
        exe = shutil.which("tcpdump")
        if not exe:
            raise CaptureError("tcpdump was not found. Install it first (macOS: it is usually included; Linux: install the tcpdump package).")
        return exe

    def interfaces(self):
        exe = self._tcpdump()
        try:
            result = subprocess.run([exe, "-D"], capture_output=True, text=True, timeout=8, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise CaptureError(f"Could not list network interfaces: {exc}") from exc
        if result.returncode:
            raise CaptureError((result.stderr or "tcpdump could not list interfaces.").strip())
        found = []
        for line in result.stdout.splitlines():
            # tcpdump -D output: "1.en0 [Up, Running]" or "1.en0 (Wi-Fi ...)"
            m = re.match(r"\s*\d+\.\s*(\S+)(?:\s+[\[(](.*)[\])])?\s*$", line)
            if m and m.group(1):
                name = m.group(1).strip()
                if name:
                    found.append({"name": name, "description": (m.group(2) or "").strip()})
        return found

    def start(self, interface):
        if not isinstance(interface, str) or not interface or len(interface) > 128:
            raise CaptureError("Choose a valid network interface.")
        available = {item["name"] for item in self.interfaces()}
        if interface not in available:
            raise CaptureError("That interface is not available. Refresh the interface list and try again.")
        with self._lock:
            if self._process and self._process.poll() is None:
                raise CaptureError("A live capture is already running. Stop it before starting another.")
            self._cleanup_unfinished()
            exe = self._tcpdump()
            path = Path(self.store.upload_dir) / f".live-{uuid.uuid4().hex}.pcap"
            log_path = Path(self.store.upload_dir) / f".live-{uuid.uuid4().hex}.log"
            log = open(log_path, "w+", encoding="utf-8")
            try:
                proc = subprocess.Popen(
                    [exe, "-i", interface, "-n", "-U", "-w", str(path)],
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                    stderr=log, close_fds=True
                )
                time.sleep(0.35)
                if proc.poll() is not None:
                    log.flush()
                    log.seek(0)
                    message = log.read().strip() or "tcpdump exited before capture could start."
                    log.close()
                    log_path.unlink(missing_ok=True)
                    path.unlink(missing_ok=True)
                    raise CaptureError(self._friendly_error(message))
            except OSError as exc:
                log.close()
                log_path.unlink(missing_ok=True)
                raise CaptureError(f"Could not start tcpdump: {exc}") from exc
            self._process, self._path, self._log = proc, path, log
            self._interface, self._started = interface, time.time()
            self._session = uuid.uuid4().hex
            return self.status()

    def status(self):
        with self._lock:
            running = bool(self._process and self._process.poll() is None)
            size = self._path.stat().st_size if self._path and self._path.exists() else 0
            stopped_error = None
            if self._process and not running and self._log:
                self._log.flush()
                self._log.seek(0)
                stopped_error = self._friendly_error(self._log.read().strip())
            return {
                "running": running, "session_active": bool(self._process and self._path), "interface": self._interface,
                "started_at": self._started, "elapsed_seconds": int(time.time() - self._started) if self._started else 0,
                "bytes_written": size, "session": self._session, "error": stopped_error,
            }

    def stop(self):
        with self._lock:
            proc, path, log = self._process, self._path, self._log
            if not proc or not path:
                raise CaptureError("There is no active capture to stop.")
            if proc.poll() is None:
                proc.send_signal(signal.SIGINT)
                try:
                    proc.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    proc.terminate()
                    try:
                        proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=2)
            log_path = Path(log.name) if log else None
            if log:
                log.flush()
                log.seek(0)
                message = log.read().strip()
                log.close()
            else:
                message = ""
            self._process = self._path = self._log = None
            self._interface = self._started = self._session = None
            if not path.exists() or path.stat().st_size < 24:
                path.unlink(missing_ok=True)
                raise CaptureError(self._friendly_error(message) if message else "No packets were captured. Check the interface and capture permissions.")
            try:
                with open(path, "rb") as stream:
                    saved = self.store.add_upload(FileStorage(stream=stream, filename="live-capture.pcap"))
            except (ValidationError, OSError) as exc:
                raise CaptureError(f"Could not save captured PCAP: {exc}") from exc
            finally:
                path.unlink(missing_ok=True)
                if log_path:
                    log_path.unlink(missing_ok=True)
            return saved

    def _cleanup_unfinished(self):
        if self._log:
            try:
                self._log.close()
            except Exception:
                pass
        if self._path:
            self._path.unlink(missing_ok=True)
        if self._log:
            try:
                Path(self._log.name).unlink(missing_ok=True)
            except Exception:
                pass
        self._process = self._path = self._log = None
        self._interface = self._started = self._session = None

    @staticmethod
    def _friendly_error(message):
        low = message.lower()
        if "permission" in low or "not permitted" in low or "bpf" in low or "operation not permitted" in low:
            return ("Capture permission denied. On macOS, grant Terminal (or your terminal app) permission to access the network, "
                    "and ensure tcpdump can open the selected interface. Do not run the Flask app as root unless you understand the security implications.")
        return message[-700:] if message else "tcpdump could not start capture."
