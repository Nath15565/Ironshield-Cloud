"""TAR decompression and metadata limits applied before tarfile allocation."""
from __future__ import annotations

import bz2
import gzip
import io
import lzma
import time


class TarBudgetExceeded(Exception):
    pass


def bounded_tar_stream(data: bytes, expanded_limit: int, deadline: float, cancel_event=None):
    # Explicit decoding ensures tarfile cannot place its decompressor below our
    # meter. LZMA also bounds decoder dictionary memory before output is read.
    if data.startswith(b"\x1f\x8b"):
        decoder = gzip.GzipFile(fileobj=io.BytesIO(data))
    elif data.startswith(b"BZh"):
        decoder = bz2.BZ2File(io.BytesIO(data))
    elif data.startswith(b"\xfd7zXZ\x00"):
        decoder = _XZReader(data)
    else:
        decoder = io.BytesIO(data)
    output = io.BytesIO()
    try:
        while True:
            if cancel_event is not None and cancel_event.is_set():
                from .scanner import ScanCancelled
                raise ScanCancelled("Archive inspection cancelled.")
            if time.monotonic() >= deadline:
                raise TarBudgetExceeded("TAR decompression deadline reached.")
            chunk = decoder.read(min(65536, max(1, expanded_limit - output.tell() + 1)))
            if not chunk:
                break
            if output.tell() + len(chunk) > expanded_limit:
                raise TarBudgetExceeded("TAR expanded-stream byte limit reached (including metadata).")
            output.write(chunk)
    finally:
        decoder.close()
    output.seek(0)
    return _MeteredTar(output, deadline, cancel_event)


class _XZReader:
    def __init__(self, data):
        self.remaining = data
        self.decoder = lzma.LZMADecompressor(memlimit=64 * 1024 * 1024)

    def read(self, size):
        while True:
            if self.decoder.eof:
                tail = self.decoder.unused_data
                stripped = tail.lstrip(b"\0")
                if (len(tail) - len(stripped)) % 4:
                    raise EOFError("Invalid XZ stream padding.")
                if not stripped:
                    return b""
                if not stripped.startswith(b"\xfd7zXZ\x00"):
                    raise EOFError("Invalid trailing XZ data.")
                self.remaining = stripped
                self.decoder = lzma.LZMADecompressor(memlimit=64 * 1024 * 1024)
            result = self.decoder.decompress(self.remaining, max_length=size)
            self.remaining = b""
            if result:
                return result
            if not self.decoder.eof and self.decoder.needs_input:
                raise EOFError("Truncated XZ archive.")

    def close(self):
        pass


class _MeteredTar:
    def __init__(self, stream, deadline, cancel):
        self.stream, self.deadline, self.cancel = stream, deadline, cancel

    def read(self, size=-1):
        if self.cancel is not None and self.cancel.is_set():
            from .scanner import ScanCancelled
            raise ScanCancelled("Archive inspection cancelled.")
        if time.monotonic() >= self.deadline:
            raise TarBudgetExceeded("TAR metadata deadline reached.")
        if size < 0 or size > 5 * 1024 * 1024:
            raise TarBudgetExceeded("TAR metadata read exceeds the supported inspection limit.")
        return self.stream.read(size)

    def seek(self, offset, whence=0):
        return self.stream.seek(offset, whence)

    def tell(self):
        return self.stream.tell()
