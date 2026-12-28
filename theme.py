import tkinter as tk
from tkinter import ttk

THEMES = {
    "dark": dict(bg="#0b0a10", panel="#171320", card="#211a2e", fg="#f2eff7", muted="#a9a0ba",
                 crimson="#e0355e", purple="#7b3fc4", ok="#4cd487", warn="#ffb454"),
    "light": dict(bg="#f4f2f7", panel="#ffffff", card="#ebe6f2", fg="#1d1826", muted="#665e76",
                  crimson="#b31e46", purple="#66309f", ok="#177a47", warn="#9a5b00"),
}
C = dict(THEMES["dark"])


def apply(root, name="dark"):
    C.update(THEMES[name])
    root.configure(bg=C["bg"])
    s = ttk.Style(root)
    s.theme_use("clam")
    s.configure(".", background=C["bg"], foreground=C["fg"], font=("Segoe UI", 10))
    s.configure("Treeview", background=C["panel"], fieldbackground=C["panel"],
                foreground=C["fg"], rowheight=28)
    s.configure("Treeview.Heading", background=C["purple"], foreground="white")
    s.map("Treeview", background=[("selected", C["crimson"])], foreground=[("selected", "white")])
    s.configure("TButton", background=C["card"], padding=7)
    s.map("TButton", background=[("active", C["purple"])], foreground=[("active", "white")])
    s.configure("Accent.TButton", background=C["crimson"], foreground="white")
    s.configure("TEntry", fieldbackground=C["panel"], foreground=C["fg"])
    s.configure("TCheckbutton", background=C["bg"])
    s.configure("Horizontal.TProgressbar", background=C["crimson"], troughcolor=C["card"])


def label(parent, text="", size=10, bold=False, color="fg", bg="bg", **kw):
    return tk.Label(parent, text=text, fg=C[color], bg=C[bg],
                    font=("Segoe UI", size, "bold" if bold else "normal"), **kw)


def dialog(root, title):
    top = tk.Toplevel(root)
    top.title(title)
    top.configure(bg=C["bg"], padx=22, pady=18)
    top.attributes("-topmost", True)
    top.resizable(False, False)
    top.lift()
    return top


def table(parent, columns):
    t = ttk.Treeview(parent, columns=[c for c, _ in columns], show="headings", height=8)
    for key, width in columns:
        t.heading(key, text=key)
        t.column(key, width=width, anchor="w")
    return t
