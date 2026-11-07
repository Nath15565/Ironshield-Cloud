"""Process-safe locks. Lock ownership is released by the OS after a crash."""
from contextlib import contextmanager
from pathlib import Path
import os
import threading
import time

_guard = threading.Lock()
_locks = {}


@contextmanager
def file_lock(path: Path, timeout=15):
    path = Path(path).absolute()
    with _guard:
        local = _locks.setdefault(str(path).casefold(), threading.RLock())
    if not local.acquire(timeout=timeout):
        raise TimeoutError("Another operation is updating this evidence store.")
    handle = None
    acquired = False
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        handle = path.open("a+b")
        end = time.monotonic() + timeout
        while True:
            try:
                handle.seek(0)
                if os.name == "nt":
                    import msvcrt
                    msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
                break
            except OSError:
                if time.monotonic() >= end:
                    raise TimeoutError("Another process is updating this evidence store.")
                time.sleep(.05)
        if os.fstat(handle.fileno()).st_size == 0:
            handle.write(b"\0")
            handle.flush()
        yield
    finally:
        try:
            if handle and acquired:
                handle.seek(0)
                if os.name == "nt":
                    import msvcrt
                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        finally:
            try:
                if handle:
                    handle.close()
            finally:
                local.release()
