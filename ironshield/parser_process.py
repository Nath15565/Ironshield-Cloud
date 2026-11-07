"""Reusable, bounded content-analysis processes. Submitted bytes are never executed.

This is resource isolation, not an OS sandbox. File authority stays in the caller.
"""
from __future__ import annotations

import atexit
import ctypes
import multiprocessing as mp
import os
import pickle
import threading
import time

MEMORY_LIMIT = 512 * 1024 * 1024
RESULT_LIMIT = 8 * 1024 * 1024
_slots = threading.BoundedSemaphore(4)
_lock = threading.Lock()
_idle = []
_all = set()


class ParserLimit(Exception):
    pass


class _Clock:
    def __init__(self, seconds):
        self.end = time.monotonic() + seconds

    def is_set(self):
        return time.monotonic() >= self.end


def _worker(connection):
    # Wait for parent-enforced job limits before importing parsers/receiving data.
    connection.send_bytes(b"ready")
    try:
        while connection.poll(15):
            action, config, args, seconds = connection.recv()
            from .scanner import MalwareRiskScanner
            scanner = object.__new__(MalwareRiskScanner)
            scanner.config = config
            scanner._inside_parser = True
            clock = _Clock(seconds)
            if action == "static":
                value = scanner._static_content_reasons(*args, cancel_event=clock)
            elif action == "archive":
                data, display_path, depth, remaining = args
                value = scanner._scan_archive_bytes(data, display_path, depth,
                    time.monotonic() - max(0, config.archive_limits.timeout_seconds - remaining), clock)
            elif action == "bytes":
                data, name, display_path, depth, remaining = args
                started = time.monotonic() - max(0, config.archive_limits.timeout_seconds - remaining)
                value = scanner.scan_bytes(data, name, display_path, depth, started, clock)
            else:
                raise ValueError("Unsupported parser request.")
            payload = pickle.dumps(value, protocol=5)
            if len(payload) > RESULT_LIMIT:
                raise ParserLimit("Parser result limit reached.")
            connection.send_bytes(payload)
    except Exception:
        # EOF communicates failure; never send attacker-derived exception text.
        pass
    finally:
        connection.close()


def _job(process):
    if os.name != "nt":
        raise ParserLimit("Parser memory enforcement requires Windows.")
    from ctypes import wintypes as w
    class Basic(ctypes.Structure):
        _fields_ = [("process_time", ctypes.c_longlong), ("job_time", ctypes.c_longlong),
                    ("flags", w.DWORD), ("minimum", ctypes.c_size_t), ("maximum", ctypes.c_size_t),
                    ("active", w.DWORD), ("affinity", ctypes.c_size_t), ("priority", w.DWORD), ("scheduling", w.DWORD)]
    class IO(ctypes.Structure):
        _fields_ = [(name, ctypes.c_ulonglong) for name in ("read_ops", "write_ops", "other_ops", "read_bytes", "write_bytes", "other_bytes")]
    class Extended(ctypes.Structure):
        _fields_ = [("basic", Basic), ("io", IO), ("process_memory", ctypes.c_size_t),
                    ("job_memory", ctypes.c_size_t), ("peak_process", ctypes.c_size_t), ("peak_job", ctypes.c_size_t)]
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateJobObjectW.argtypes = [ctypes.c_void_p, w.LPCWSTR]
    kernel.CreateJobObjectW.restype = w.HANDLE
    kernel.SetInformationJobObject.argtypes = [w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD]
    kernel.AssignProcessToJobObject.argtypes = [w.HANDLE, w.HANDLE]
    kernel.CloseHandle.argtypes = [w.HANDLE]
    handle = kernel.CreateJobObjectW(None, None)
    if not handle:
        raise ParserLimit("Parser job could not be created.")
    info = Extended()
    info.basic.flags = 0x100 | 0x2000  # process memory + kill on job close
    info.process_memory = MEMORY_LIMIT
    if not kernel.SetInformationJobObject(handle, 9, ctypes.byref(info), ctypes.sizeof(info)) or not kernel.AssignProcessToJobObject(handle, w.HANDLE(int(process.sentinel))):
        kernel.CloseHandle(handle)
        raise ParserLimit("Parser memory limit could not be enforced.")
    return kernel, handle


class _Process:
    def __init__(self):
        context = mp.get_context("spawn")
        self.connection, child = context.Pipe()
        self.process = context.Process(target=_worker, args=(child,), daemon=True)
        self.job = None
        self.uses = 0
        try:
            self.process.start()
            child.close()
            self.job = _job(self.process)
            if not self.connection.poll(10) or self.connection.recv_bytes(16) != b"ready":
                raise ParserLimit("Parser startup deadline reached.")
        except Exception:
            self.close()
            raise

    def close(self):
        if self.process.pid is not None:
            if self.process.is_alive():
                self.process.terminate()
            self.process.join(2)
            if self.process.is_alive():
                self.process.kill()
                self.process.join(2)
            self.process.close()
        self.connection.close()
        if self.job:
            kernel, handle = self.job
            kernel.CloseHandle(handle)
            self.job = None


def inspect(action, config, args, cancel_event=None, seconds=12):
    from .scanner import ScanCancelled
    def cancelled():
        if cancel_event is not None and cancel_event.is_set():
            raise ScanCancelled("Content inspection cancelled.")
    while not _slots.acquire(timeout=.05):
        cancelled()
    worker = None
    healthy = False
    try:
        cancelled()
        with _lock:
            while _idle:
                worker = _idle.pop()
                if worker.process.is_alive():
                    break
                _all.discard(worker)
                worker.close()
                worker = None
        if worker is None:
            worker = _Process()
            with _lock:
                _all.add(worker)
        deadline = time.monotonic() + max(.05, min(12, seconds))
        failure = []
        def send():
            try:
                worker.connection.send((action, config, args, max(.05, min(12, seconds))))
            except Exception as exc:
                failure.append(exc)
        sender = threading.Thread(target=send, daemon=True)
        sender.start()
        while sender.is_alive():
            cancelled()
            if time.monotonic() >= deadline:
                raise ParserLimit("Parser input deadline reached.")
            sender.join(.02)
        if failure:
            raise ParserLimit("Parser input transfer failed.")
        while not worker.connection.poll(.02):
            cancelled()
            if time.monotonic() >= deadline:
                raise ParserLimit("Parser time limit reached.")
            if not worker.process.is_alive():
                raise ParserLimit("Parser stopped under its resource limits.")
        cancelled()
        value = pickle.loads(worker.connection.recv_bytes(RESULT_LIMIT))
        worker.uses += 1
        healthy = worker.uses < 100
        return value
    except ScanCancelled:
        raise
    except Exception as exc:
        raise ParserLimit("Content parser could not complete within enforced limits.") from exc
    finally:
        if worker is not None:
            with _lock:
                if healthy:
                    _idle.append(worker)
                else:
                    _all.discard(worker)
                    worker.close()
        _slots.release()


def close_workers():
    with _lock:
        workers = list(_idle)
        _idle.clear()
        for worker in workers:
            _all.discard(worker)
            worker.close()


atexit.register(close_workers)
