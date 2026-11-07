"""Shared colors and native Tk/ttk styling for the dark desktop interface."""
from tkinter import ttk

COLORS = {
    "bg": "#0c1016", "panel": "#151c25", "panel_soft": "#1b2531",
    "sidebar": "#101720", "sidebar_muted": "#9caec2", "sidebar_active": "#193440",
    "text": "#edf4fb", "muted": "#adbed0", "line": "#324252",
    "accent": "#4ad7ed", "accent_dark": "#28b6cf", "on_accent": "#09202a",
    "danger": "#a53445", "danger_dark": "#87283b", "critical": "#e7a6f5",
    "clean": "#73dac2", "low": "#82c7ed", "medium": "#ffd078", "high": "#ff9aa6",
}


def configure_theme(root):
    root.option_add("*Background", COLORS["panel"])
    root.option_add("*Foreground", COLORS["text"])
    root.option_add("*insertBackground", COLORS["accent"])
    root.option_add("*selectBackground", COLORS["sidebar_active"])
    root.option_add("*selectForeground", COLORS["text"])
    root.option_add("*highlightBackground", COLORS["line"])
    root.option_add("*highlightColor", COLORS["accent"])
    root.option_add("*Font", "{Segoe UI} 10")
    style = ttk.Style(root)
    style.theme_use("clam")
    style.configure(".", background=COLORS["panel"], foreground=COLORS["text"],
                    fieldbackground=COLORS["panel_soft"], bordercolor=COLORS["line"],
                    lightcolor=COLORS["line"], darkcolor=COLORS["line"], font=("Segoe UI", 10))
    style.configure("Treeview", rowheight=32, background=COLORS["panel"],
                    fieldbackground=COLORS["panel"], foreground=COLORS["text"], borderwidth=0)
    style.configure("Treeview.Heading", background=COLORS["panel_soft"], foreground=COLORS["muted"],
                    font=("Segoe UI", 9, "bold"), relief="flat", padding=(8, 7))
    style.map("Treeview", background=[("selected", COLORS["sidebar_active"])], foreground=[("selected", COLORS["text"])])
    style.map("Treeview.Heading", background=[("active", COLORS["sidebar_active"])])
    for name in ("TButton", "TCombobox", "TEntry", "TCheckbutton", "TRadiobutton", "TNotebook.Tab"):
        style.map(name, background=[("active", COLORS["sidebar_active"]), ("selected", COLORS["sidebar_active"])],
                  foreground=[("disabled", "#738599"), ("active", COLORS["text"])],
                  fieldbackground=[("readonly", COLORS["panel_soft"])])
    style.configure("TButton", padding=(12, 7))
    style.configure("TNotebook", background=COLORS["bg"], borderwidth=0)
    style.configure("TNotebook.Tab", padding=(12, 8))
    style.configure("Horizontal.TProgressbar", troughcolor=COLORS["panel_soft"], background=COLORS["accent"], bordercolor=COLORS["line"])
    for name in ("Vertical.TScrollbar", "Horizontal.TScrollbar"):
        style.configure(name, background=COLORS["line"], troughcolor=COLORS["panel"], arrowcolor=COLORS["muted"], borderwidth=0)
    return style


def dark_titlebar(window):
    """Use Windows' dark caption when available; other platforms simply skip it."""
    import os
    if os.name != "nt":
        return
    try:
        import ctypes
        from ctypes import wintypes
        user32 = ctypes.windll.user32
        user32.GetAncestor.argtypes = (wintypes.HWND, wintypes.UINT)
        user32.GetAncestor.restype = wintypes.HWND
        hwnd = user32.GetAncestor(window.winfo_id(), 2)
        enabled = ctypes.c_int(1)
        ctypes.windll.dwmapi.DwmSetWindowAttribute(wintypes.HWND(hwnd), 20, ctypes.byref(enabled), 4)
    except (AttributeError, OSError):
        pass
