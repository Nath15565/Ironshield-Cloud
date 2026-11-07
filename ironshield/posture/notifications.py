from __future__ import annotations

import os
import threading
from collections.abc import Callable
from typing import Any


ChangeCallback = Callable[[str], None]
StatusCallback = Callable[[str], None]


# A small set of fixed, read-only registry scopes covers the policy-backed
# controls collected by the first release. The 15-minute reconciliation timer
# remains a fallback for CIM, firmware, WMI, and missed/offline changes.
READ_ONLY_POSTURE_WATCH_KEYS: tuple[tuple[str, str], ...] = (
    ("HKEY_LOCAL_MACHINE", r"SYSTEM\CurrentControlSet\Control"),
    ("HKEY_LOCAL_MACHINE", r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy"),
    ("HKEY_LOCAL_MACHINE", r"SOFTWARE\Microsoft\Windows Defender"),
    ("HKEY_LOCAL_MACHINE", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer"),
    ("HKEY_LOCAL_MACHINE", r"SOFTWARE\Policies\Microsoft\Windows"),
)


class WindowsRegistryPostureSignal:
    """Signal posture drift through RegNotifyChangeKeyValue without polling.

    This adapter observes only fixed HKLM scopes and invokes a callback when a
    key name or value changes. It does not read values and has no write path.
    Unsupported or inaccessible keys are skipped; periodic reconciliation
    remains responsible for complete multi-provider coverage.
    """

    def __init__(
        self,
        *,
        platform: str | None = None,
        registry_module: Any | None = None,
        status_callback: StatusCallback | None = None,
    ) -> None:
        self.platform = platform or os.name
        self.registry_module = registry_module
        self.status_callback = status_callback
        self._callback: ChangeCallback | None = None
        self._thread: threading.Thread | None = None
        self._stop_handle: int | None = None
        self._native: tuple[Any, Any, Any] | None = None
        self._guard = threading.Lock()

    @property
    def running(self) -> bool:
        thread = self._thread
        return bool(thread is not None and thread.is_alive())

    def start(self, callback: ChangeCallback) -> bool:
        with self._guard:
            if self.running:
                return True
            if self.platform != "nt":
                self._emit_status("Native posture registry notifications are available only on Windows.")
                return False
            try:
                ctypes, advapi32, kernel32 = _native_libraries()
                stop_handle = kernel32.CreateEventW(None, True, False, None)
                if not stop_handle:
                    raise OSError(ctypes.get_last_error(), "CreateEventW failed")
            except (AttributeError, ImportError, OSError) as exc:
                self._emit_status(f"Native posture registry notifications are unavailable: {exc}")
                return False
            self._callback = callback
            self._stop_handle = int(stop_handle)
            self._native = (ctypes, advapi32, kernel32)
            self._thread = threading.Thread(
                target=self._run,
                name="IronShieldPostureRegistrySignal",
                daemon=True,
            )
            self._thread.start()
            return True

    def stop(self) -> None:
        with self._guard:
            thread = self._thread
            stop_handle = self._stop_handle
            native = self._native
        if stop_handle is not None and native is not None:
            native[2].SetEvent(stop_handle)
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=5.0)
        with self._guard:
            if self._thread is not None and self._thread.is_alive():
                self._emit_status("Posture registry notification worker did not stop within five seconds.")
                return
            if self._stop_handle is not None and self._native is not None:
                self._native[2].CloseHandle(self._stop_handle)
            self._thread = None
            self._stop_handle = None
            self._native = None
            self._callback = None

    def _run(self) -> None:
        assert self._native is not None
        assert self._stop_handle is not None
        ctypes, advapi32, kernel32 = self._native
        try:
            import winreg as imported_winreg

            winreg = self.registry_module or imported_winreg
        except (AttributeError, ImportError) as exc:
            self._emit_status(f"Windows registry notifications could not start: {exc}")
            return

        keys: list[Any] = []
        events: list[int] = []
        labels: list[str] = []
        try:
            access = int(getattr(winreg, "KEY_NOTIFY", 0x0010))
            access |= int(getattr(winreg, "KEY_WOW64_64KEY", 0))
            for root_name, subkey in READ_ONLY_POSTURE_WATCH_KEYS:
                try:
                    root = getattr(winreg, root_name)
                    key = winreg.OpenKey(root, subkey, 0, access)
                    event = kernel32.CreateEventW(None, False, False, None)
                    if not event:
                        key.Close()
                        continue
                    result = advapi32.RegNotifyChangeKeyValue(
                        int(key),
                        True,
                        0x00000001 | 0x00000004,
                        event,
                        True,
                    )
                    if result != 0:
                        kernel32.CloseHandle(event)
                        key.Close()
                        continue
                except (AttributeError, FileNotFoundError, PermissionError, OSError):
                    continue
                keys.append(key)
                events.append(int(event))
                labels.append(f"registry:{subkey}")

            if not events:
                self._emit_status("No supported posture registry notification scopes were accessible.")
                return
            self._emit_status(f"Watching {len(events)} posture registry scope(s) with Windows notifications.")
            handles = (ctypes.c_void_p * (len(events) + 1))(self._stop_handle, *events)
            while True:
                wait_result = int(kernel32.WaitForMultipleObjects(len(handles), handles, False, 0xFFFFFFFF))
                if wait_result == 0:
                    return
                index = wait_result - 1
                if index < 0 or index >= len(events):
                    self._emit_status(f"Posture registry notification wait failed ({wait_result}).")
                    return
                callback = self._callback
                if callback is not None:
                    try:
                        callback(labels[index])
                    except Exception as exc:  # Consumer boundary must not stop monitoring.
                        self._emit_status(f"Posture registry notification callback failed: {exc}")
                result = advapi32.RegNotifyChangeKeyValue(
                    int(keys[index]),
                    True,
                    0x00000001 | 0x00000004,
                    events[index],
                    True,
                )
                if result != 0:
                    self._emit_status(f"Posture registry notification could not be rearmed ({result}).")
                    return
        finally:
            for event in events:
                kernel32.CloseHandle(event)
            for key in keys:
                try:
                    key.Close()
                except OSError:
                    pass

    def _emit_status(self, message: str) -> None:
        if self.status_callback is not None:
            try:
                self.status_callback(message)
            except Exception:
                pass


def _native_libraries() -> tuple[Any, Any, Any]:
    import ctypes
    from ctypes import wintypes

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32.RegNotifyChangeKeyValue.argtypes = (
        wintypes.HANDLE,
        wintypes.BOOL,
        wintypes.DWORD,
        wintypes.HANDLE,
        wintypes.BOOL,
    )
    advapi32.RegNotifyChangeKeyValue.restype = wintypes.LONG
    kernel32.CreateEventW.argtypes = (wintypes.LPVOID, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR)
    kernel32.CreateEventW.restype = wintypes.HANDLE
    kernel32.SetEvent.argtypes = (wintypes.HANDLE,)
    kernel32.SetEvent.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.WaitForMultipleObjects.argtypes = (
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
        wintypes.BOOL,
        wintypes.DWORD,
    )
    kernel32.WaitForMultipleObjects.restype = wintypes.DWORD
    return ctypes, advapi32, kernel32
