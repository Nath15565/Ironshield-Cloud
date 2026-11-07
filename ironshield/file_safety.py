"""Local regular-file boundaries and stable Windows read/delete handles."""
from contextlib import contextmanager
from pathlib import Path
import os
import stat


def regular_path(path, *, missing_ok=False, directory=False):
    path = Path(path).expanduser().absolute()
    if os.name == "nt" and (str(path).startswith(("\\\\", "//")) or ":" in str(path)[2:]):
        raise ValueError("Choose a regular local file, not a network/device path or alternate stream.")
    for part in (path, *path.parents):
        try:
            info = part.lstat()
        except FileNotFoundError:
            if missing_ok:
                continue
            raise
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError("Links and reparse points are not permitted for this operation.")
    if path.exists() and not (path.is_dir() if directory else path.is_file()):
        raise ValueError("Choose a regular file.")
    return path


def identity(path):
    value = Path(path).stat()
    return (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns, value.st_ctime_ns)


@contextmanager
def locked_file(path, *, delete_access=False):
    path = regular_path(path)
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes
        import msvcrt
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                     wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
        kernel.CreateFileW.restype = wintypes.HANDLE
        kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        handle = kernel.CreateFileW(str(path), 0x80000000 | (0x10000 if delete_access else 0),
                                    1, None, 3, 0x00200000, None)
        if handle == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
        except BaseException:
            kernel.CloseHandle(handle)
            raise
        stream = os.fdopen(fd, "rb")
    else:
        stream = os.fdopen(os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)), "rb")
    try:
        # Recheck the path after opening; refuse a handle/path identity mismatch.
        regular_path(path)
        info, current = os.fstat(stream.fileno()), path.stat()
        if not stat.S_ISREG(info.st_mode) or (info.st_dev, info.st_ino) != (current.st_dev, current.st_ino):
            raise OSError("The file changed while it was opened.")
        yield stream
    finally:
        stream.close()


def delete_open_file(stream, path):
    """Delete the file represented by our verified handle, not a replacement path."""
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes
        import msvcrt
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.SetFileInformationByHandle.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]
        kernel.SetFileInformationByHandle.restype = wintypes.BOOL
        flag = wintypes.BOOL(True)
        if not kernel.SetFileInformationByHandle(msvcrt.get_osfhandle(stream.fileno()), 4,
                                                 ctypes.byref(flag), ctypes.sizeof(flag)):
            raise ctypes.WinError(ctypes.get_last_error())
    else:
        info, current = os.fstat(stream.fileno()), Path(path).stat()
        if (info.st_dev, info.st_ino) != (current.st_dev, current.st_ino):
            raise OSError("The target was replaced; refusing deletion.")
        Path(path).unlink()


def validate_output(path, inputs=(), *, protected_root=None):
    target = regular_path(path, missing_ok=True)
    resolved = target.resolve(strict=False)
    if protected_root and resolved.is_relative_to(Path(protected_root).resolve()) and not resolved.is_relative_to(Path(protected_root).resolve() / "reports"):
        raise ValueError("Reports must not overwrite internal evidence or application data.")
    for value in inputs:
        source = Path(value).absolute()
        if resolved == source.resolve(strict=False) or (source.is_dir() and resolved.is_relative_to(source.resolve())):
            raise ValueError("The report destination must be outside the selected scan inputs.")
        if target.exists() and source.exists() and os.path.samefile(target, source):
            raise ValueError("The report must not overwrite an alias of the scanned file.")
    return target


def copy_alternate_streams(source, destination):
    """Preserve Windows named streams (including Mark of the Web) before removal.

    Reject unreadable/oversized streams rather than silently lose their contents.
    The caller holds the source's main stream open against replacement/deletion.
    """
    if os.name != "nt":
        return
    import ctypes
    from ctypes import wintypes
    import msvcrt
    class StreamData(ctypes.Structure):
        _fields_ = [("size", ctypes.c_longlong), ("name", wintypes.WCHAR * 296)]
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.FindFirstStreamW.argtypes = [wintypes.LPCWSTR, ctypes.c_int, ctypes.POINTER(StreamData), wintypes.DWORD]
    kernel.FindFirstStreamW.restype = wintypes.HANDLE
    kernel.FindNextStreamW.argtypes = [wintypes.HANDLE, ctypes.POINTER(StreamData)]
    kernel.FindNextStreamW.restype = wintypes.BOOL
    kernel.FindClose.argtypes = [wintypes.HANDLE]
    kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    kernel.CreateFileW.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    data = StreamData()
    search = kernel.FindFirstStreamW(str(source), 0, ctypes.byref(data), 0)
    if search == ctypes.c_void_p(-1).value:
        error = ctypes.get_last_error()
        if error in (38, 87):  # No named streams, or a filesystem without streams.
            return
        raise ctypes.WinError(error)
    total = 0
    try:
        while True:
            name = data.name
            if name != "::$DATA":
                total += data.size
                if total > 16 * 1024 * 1024 or not name.startswith(":") or not name.endswith(":$DATA"):
                    raise ValueError("Alternate streams exceed safe preservation limits; original retained.")
                stream_name = name[:-6]
                handle = kernel.CreateFileW(str(source) + stream_name, 0x80000000, 5, None, 3, 0, None)
                if handle == ctypes.c_void_p(-1).value:
                    raise ctypes.WinError(ctypes.get_last_error())
                try:
                    fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
                except BaseException:
                    kernel.CloseHandle(handle)
                    raise
                with os.fdopen(fd, "rb") as incoming:
                    contents = incoming.read(16 * 1024 * 1024 + 1)
                if len(contents) != data.size:
                    raise OSError("Alternate stream changed while being preserved; original retained.")
                with open(str(destination) + stream_name, "wb") as outgoing:
                    outgoing.write(contents)
                    outgoing.flush()
                    os.fsync(outgoing.fileno())
            if not kernel.FindNextStreamW(search, ctypes.byref(data)):
                error = ctypes.get_last_error()
                if error != 38:
                    raise ctypes.WinError(error)
                break
    finally:
        kernel.FindClose(search)
