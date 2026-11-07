"""Shared inbox executable selection, independent of launch directory/env."""
from __future__ import annotations

import ctypes
import ntpath
import os
import tempfile


def trusted_system_directory() -> str:
    if os.name == "nt":
        buffer = ctypes.create_unicode_buffer(32768)
        length = ctypes.windll.kernel32.GetSystemDirectoryW(buffer, len(buffer))
        if not 0 < length < len(buffer):
            raise OSError("Windows system directory could not be resolved.")
        return buffer.value
    return r"C:\Windows\System32"  # non-Windows injected-executor tests only


def trusted_executable(name: str) -> str:
    root = trusted_system_directory()
    if name.casefold() in {"powershell", "powershell.exe"}:
        return ntpath.join(root, "WindowsPowerShell", "v1.0", "powershell.exe")
    if name.casefold() in {"tasklist", "tasklist.exe"}:
        return ntpath.join(root, "tasklist.exe")
    raise ValueError("Unsupported inbox executable.")


def trusted_environment() -> dict[str, str]:
    system = trusted_system_directory()
    windows = ntpath.dirname(system)
    ps = ntpath.join(system, "WindowsPowerShell", "v1.0")
    return {"SystemRoot": windows, "WINDIR": windows,
            "SystemDrive": ntpath.splitdrive(windows)[0],
            "COMSPEC": ntpath.join(system, "cmd.exe"),
            "PATH": os.pathsep.join((system, ntpath.join(system, "Wbem"), ps)),
            "PSModulePath": ntpath.join(ps, "Modules"),
            "TEMP": tempfile.gettempdir(), "TMP": tempfile.gettempdir()}


def launch_options() -> dict:
    return {"cwd": trusted_system_directory(), "env": trusted_environment(), "shell": False}
