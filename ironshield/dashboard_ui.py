"""Focused overview over the existing health and scan presentation contracts."""
import tkinter as tk
from tkinter import ttk

from .theme import COLORS as C


def label(parent, text=None, variable=None, size=10, color="text", bold=False, **kwargs):
    return tk.Label(parent, text=text, textvariable=variable, bg=parent.cget("bg"), fg=C[color],
                    font=("Segoe UI", size, "bold" if bold else "normal"), anchor="w", justify="left", **kwargs)


def draw_shield(canvas, x, y, scale=1):
    points = [(0, -22), (20, -15), (18, 8), (10, 20), (0, 26), (-10, 20), (-18, 8), (-20, -15)]
    canvas.create_polygon(*[v for px, py in points for v in (x + px * scale, y + py * scale)],
                          outline=C["accent"], fill=C["sidebar_active"], width=3)
    canvas.create_line(x, y-18*scale, x, y+20*scale, fill=C["line"], width=2)


def build_overview(app):
    frame = app._view_frame("home")
    frame.columnconfigure(0, weight=1)
    frame.rowconfigure(0, weight=1)
    canvas = tk.Canvas(frame, bg=C["bg"], highlightthickness=0)
    scroll = ttk.Scrollbar(frame, orient="vertical", command=canvas.yview)
    canvas.configure(yscrollcommand=scroll.set)
    canvas.grid(row=0, column=0, sticky="nsew")
    scroll.grid(row=0, column=1, sticky="ns")
    body = tk.Frame(canvas, bg=C["bg"])
    body.columnconfigure(0, weight=1)
    slot = canvas.create_window(0, 0, window=body, anchor="nw")
    body.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
    canvas.bind("<Configure>", lambda e: canvas.itemconfigure(slot, width=e.width))
    app.overview_canvas = canvas
    def wheel(event):
        if app.current_view == "home":
            canvas.yview_scroll(-int(event.delta / 120), "units")
    app.bind("<MouseWheel>", wheel, add="+")

    hero = app._card(body, padx=18, pady=18)
    hero.grid(row=0, column=0, sticky="ew")
    hero.columnconfigure(1, weight=1)
    app.overview_gauge = tk.Canvas(hero, width=166, height=160, bg=C["panel"], highlightthickness=0)
    app.overview_gauge.grid(row=0, column=0, rowspan=4, padx=(0, 22))
    label(hero, "Security overview", size=22, bold=True).grid(row=0, column=1, sticky="w")
    label(hero, variable=app.health_label_var, size=11, color="accent", wraplength=430).grid(row=1, column=1, sticky="w", pady=(5, 0))
    label(hero, "Based on observed checks, not a safety guarantee.", color="muted", size=9, wraplength=430).grid(row=2, column=1, sticky="w", pady=5)
    label(hero, variable=app.health_confidence_var, color="muted", size=9, wraplength=430).grid(row=3, column=1, sticky="w")
    states = tk.Frame(hero, bg=C["panel"])
    states.grid(row=0, column=2, rowspan=4, sticky="nsew", padx=(18, 0))
    app.overview_signals = {}
    for row, (key, name) in enumerate((("defender.real_time_protection", "Microsoft Defender"),
                                      ("device.memory_integrity", "Memory integrity"),
                                      ("device.lsa_protection", "LSA protection"))):
        value = tk.StringVar(value="Not verified")
        label(states, name, bold=True, size=10).grid(row=row*2, column=0, sticky="w", pady=(4, 0))
        status = label(states, variable=value, color="medium", size=9)
        status.grid(row=row*2+1, column=0, sticky="w", pady=(0, 5))
        app.overview_signals[key] = (value, status)
    footer = tk.Frame(hero, bg=C["panel"])
    footer.grid(row=4, column=0, columnspan=3, sticky="ew", pady=(12, 0))
    footer.columnconfigure(0, weight=1)
    label(footer, variable=app.health_refresh_var, color="muted", size=9).grid(row=0, column=0, sticky="w")
    app._button(footer, "Refresh Windows checks", app.refresh_windows_overview).grid(row=0, column=1, padx=(8, 8))
    app._button(footer, "See checks and score  →", lambda: app.show_view("health_details")).grid(row=0, column=2)

    middle = tk.Frame(body, bg=C["bg"])
    middle.grid(row=1, column=0, sticky="ew", pady=14)
    middle.columnconfigure(0, weight=3, uniform="overview-middle")
    middle.columnconfigure(1, weight=2, uniform="overview-middle")
    scan = app._card(middle, padx=18, pady=16)
    scan.grid(row=0, column=0, sticky="nsew", padx=(0, 7))
    label(scan, "Check something suspicious", size=16, bold=True).pack(anchor="w")
    scan_area = tk.Frame(scan, bg=C["panel_soft"], highlightthickness=1, highlightbackground=C["line"], padx=10, pady=10)
    scan_area.pack(fill="both", expand=True, pady=(14, 0))
    app.overview_scan_canvas = tk.Canvas(scan_area, width=110, height=74, bg=C["panel_soft"], highlightthickness=0)
    app.overview_scan_canvas.pack()
    app.overview_scan_phase = 0
    app.overview_scan_title = tk.StringVar(value="Choose a file to inspect")
    label(scan_area, variable=app.overview_scan_title, size=13, bold=True).pack(pady=(4, 0))
    label(scan_area, "Static inspection or a combined Defender check", size=9, color="muted").pack(pady=(5, 12))
    buttons = tk.Frame(scan_area, bg=C["panel_soft"])
    buttons.pack()
    app._button(buttons, "Choose file", app.scan_file, variant="primary").pack(side="left", padx=4)
    app._button(buttons, "Choose folder", app.scan_folder).pack(side="left", padx=4)
    app._button(scan_area, "Check file with Defender", app.check_file_with_defender, policy_action="remediation").pack(pady=(9, 0))
    label(scan, "Defender uses your existing Windows settings.", size=9, color="muted").pack(pady=(9, 0))

    attention = app._card(middle, padx=16, pady=16)
    attention.grid(row=0, column=1, sticky="nsew", padx=(7, 0))
    label(attention, "Needs your attention", size=16, bold=True).pack(anchor="w")
    app.overview_attention = tk.Frame(attention, bg=C["panel"])
    app.overview_attention.pack(fill="both", expand=True, pady=8)
    app._button(attention, "Review all checks  →", lambda: app.show_view("health_details")).pack(fill="x", pady=(0, 8))
    app._button(attention, "Open Windows Security", lambda: app._open_health_action("windows_security")).pack(fill="x")

    activity = app._card(body, padx=18, pady=16)
    activity.grid(row=2, column=0, sticky="ew")
    bar = tk.Frame(activity, bg=C["panel"])
    bar.pack(fill="x")
    label(bar, "Recent protection activity", size=16, bold=True).pack(side="left")
    app._button(bar, "Windows Companion  →", app.open_windows_companion).pack(side="right")
    app.overview_activity = tk.Frame(activity, bg=C["panel"])
    app.overview_activity.pack(fill="x", pady=(8, 0))
    controls = tk.Frame(body, bg=C["bg"])
    controls.grid(row=3, column=0, sticky="ew", pady=(12, 4))
    app._button(controls, "Guided health check", app.start_guided_health_check).pack(side="left", padx=8)
    label(controls, variable=app.health_title_var, size=9, color="muted").pack(side="right")
    draw_gauge(app.overview_gauge, None, 0, True)
    update_overview(app, None, None, ())
    animate_scan(app)


def draw_gauge(canvas, score, confidence, low_confidence):
    canvas.delete("all")
    active = 0 if score is None else round(max(0, min(100, score)) * 24 / 100)
    color = C["accent"] if score is not None and score >= 75 else C["medium"] if score is None or score >= 50 else C["high"]
    for index in range(24):
        canvas.create_arc(15, 7, 151, 143, start=90-index*15, extent=-11, style="arc",
                          width=11, outline=color if index < active else C["line"])
    canvas.create_text(83, 63, text="—" if score is None else str(score), fill=C["text"], font=("Segoe UI", 29, "bold"))
    canvas.create_text(83, 94, text="NO SCORE" if score is None else "/ 100", fill=C["muted"], font=("Segoe UI", 9))
    canvas.create_text(83, 153, text=f"{confidence:.0f}% evidence coverage", fill=C["medium"] if low_confidence else C["muted"], font=("Segoe UI", 8))


def update_overview(app, assessment, state, activity):
    if not hasattr(app, "overview_attention"):
        return
    signals = {s.signal_id: s for s in assessment.signals} if assessment else {}
    for key, (variable, widget) in app.overview_signals.items():
        signal = signals.get(key)
        # Knownness and freshness come from the health engine, not a truthy registry value.
        text = signal.state if signal and signal.known else "Not verified"
        variable.set(text)
        widget.configure(fg=C["clean"] if text.casefold() in {"enabled", "on", "healthy"} else C["medium"])
    draw_gauge(app.overview_gauge, assessment.overall_score if assessment else None,
               assessment.confidence_percent if assessment else 0, state.low_confidence if state else True)
    for widget in app.overview_attention.winfo_children():
        widget.destroy()
    items = state.attention_items[:2] if state else ()
    if not items:
        label(app.overview_attention, "No current evidence yet" if assessment is None else "No known deductions need attention",
              size=11, bold=True, wraplength=300).pack(anchor="w", pady=12)
        label(app.overview_attention, "Refresh the overview to check Windows. Coverage limits remain visible in the detailed checks.",
              size=9, color="muted", wraplength=300).pack(anchor="w")
    for item in items:
        card = tk.Frame(app.overview_attention, bg=C["panel_soft"], padx=12, pady=10)
        card.pack(fill="x", pady=5)
        label(card, item.title, size=10, bold=True, color="medium", wraplength=300).pack(anchor="w")
        label(card, item.recommended_action, size=9, color="muted", wraplength=300).pack(anchor="w", pady=(5, 0))
    for widget in app.overview_activity.winfo_children():
        widget.destroy()
    if not activity:
        label(app.overview_activity, "No recorded activity yet. Refresh or run a check to begin.", color="muted").pack(anchor="w", pady=12)
    for item in activity[:3]:
        row = tk.Frame(app.overview_activity, bg=C["panel"], pady=9)
        row.pack(fill="x")
        row.columnconfigure(0, weight=1)
        label(row, item.detail[:130], size=10, wraplength=630).grid(row=0, column=0, sticky="w")
        label(row, item.kind + " • " + item.status, size=8, color="accent").grid(row=1, column=0, sticky="w", pady=(3, 0))
        label(row, item.timestamp.replace("T", " ")[:19], size=9, color="muted").grid(row=0, column=1, sticky="e")
        tk.Frame(app.overview_activity, height=1, bg=C["line"]).pack(fill="x")


def animate_scan(app):
    canvas = app.overview_scan_canvas
    canvas.delete("all")
    busy = bool(app.scan_in_progress)
    app.overview_scan_phase = (app.overview_scan_phase + 8) % 360 if busy else 0
    phase = app.overview_scan_phase
    for start in (30+phase, 210+phase):
        canvas.create_arc(24, 2, 86, 64, start=start, extent=115, style="arc", width=3,
                          outline=C["accent"] if busy else C["line"])
    canvas.create_line(43, 15, 61, 15, 70, 24, 70, 53, 43, 53, 43, 15, fill=C["text"], width=2)
    canvas.create_line(61, 15, 61, 25, 70, 25, fill=C["text"], width=2)
    app.overview_scan_title.set("Check in progress…" if busy else "Choose a file to inspect")
    # Animation indicates work only; actual numeric progress remains in the scan session strip.
    app.overview_animation_job = app.after(100 if busy else 500, lambda: animate_scan(app))
