"""Runs on the computer being helped. Visible window; nothing happens without the owner."""
import platform, queue, threading, time
import tkinter as tk
from tkinter import ttk, messagebox
import core, host, theme, winio, notify
from theme import C


class AgentApp:
    def __init__(self, root):
        self.root, self.jobs = root, queue.Queue()
        self.prompts, self.session = [], None
        theme.apply(root)
        root.title("Crimson Agent v7")
        root.geometry("700x680")
        self.desktop = winio.Desktop()
        self.tray = notify.Tray(root)
        self.server = host.HostServer(self, self.desktop)
        theme.label(root, "CRIMSON AGENT", 20, True, "crimson").pack(pady=(14, 0))
        theme.label(root, f"{platform.node()}  |  identity {core.pretty_fingerprint(self.server.identity.fingerprint)}",
                    11).pack()
        theme.label(root, self.desktop.rdp_status(), color="muted").pack()
        self.state = theme.label(root, "No active session", 13, True, "ok")
        self.state.pack(pady=8)

        perms = tk.Frame(root, bg=C["bg"])
        perms.pack()
        theme.label(perms, "Permissions for the active session (untick to remove):", color="muted").grid(columnspan=3)
        self.vars = {}
        for i, (key, text) in enumerate(core.PERMISSIONS.items()):
            var = self.vars[key] = tk.BooleanVar()
            box = ttk.Checkbutton(perms, text=text, variable=var, state="disabled",
                                  command=lambda k=key: self.toggle(k))
            box.grid(row=1 + i // 3, column=i % 3, sticky="w", padx=8)
            var.box = box
        ttk.Button(root, text="DISCONNECT ALL SESSIONS  (Ctrl+Alt+F12)", style="Accent.TButton",
                   command=self.end_all).pack(pady=10)

        theme.label(root, "Devices", bold=True).pack(anchor="w", padx=16)
        self.devices = theme.table(root, [("Computer", 200), ("IP", 130), ("Last session", 150), ("Status", 100)])
        self.devices.pack(fill="x", padx=16)
        row = tk.Frame(root, bg=C["bg"])
        row.pack(anchor="w", padx=16, pady=4)
        ttk.Button(row, text="Revoke", command=lambda: self.set_revoked(True)).pack(side="left")
        ttk.Button(row, text="Unblock", command=lambda: self.set_revoked(False)).pack(side="left", padx=6)
        theme.label(root, "Audit log", bold=True).pack(anchor="w", padx=16)
        self.log = theme.table(root, [("Time", 140), ("Event", 150), ("Details", 340)])
        self.log.pack(fill="both", expand=True, padx=16, pady=(0, 12))
        root.protocol("WM_DELETE_WINDOW", self.quit)
        try:
            self.server.start()
        except OSError as exc:
            messagebox.showerror("Agent", f"Cannot listen on port {core.AGENT_PORT}. Is an agent already running?\n{exc}")
            raise SystemExit(1)
        threading.Thread(target=self.discovery, daemon=True).start()
        self.pump()
        self.refresh()

    # --- thread bridge ---
    def pump(self):
        while not self.jobs.empty():
            self.jobs.get()()
        if self.session and winio.panic_pressed():
            self.end_all()
        self.root.after(80, self.pump)

    def later(self, fn):
        self.jobs.put(fn)

    # --- called from server threads ---
    def show_code(self, info):
        info = dict(info)

        def build():
            top = theme.dialog(self.root, "Connection request")
            theme.label(top, f"{info['name']} ({info['ip']}) wants to connect", 12, True).pack()
            theme.label(top, "Only continue if you know this person and asked for help.", color="warn").pack(pady=4)
            theme.label(top, info["code"], 36, True, "crimson").pack()
            left = theme.label(top, color="muted")
            left.pack()
            theme.label(top, f"This PC's identity: {core.pretty_fingerprint(info['fingerprint'])}").pack(pady=6)
            ttk.Button(top, text="Cancel request", command=self.server.cancel_pending).pack()
            top.protocol("WM_DELETE_WINDOW", self.server.cancel_pending)
            end = time.time() + info["ttl"]

            def tick():
                if top.winfo_exists():
                    left.config(text=f"Read this code to them. Expires in {max(0, int(end - time.time()))} s")
                    top.after(500, tick)
            tick()
            self.prompts.append((top, None))
        self.later(build)

    def _prompt(self, title, build_body, result):
        """Blocks a server thread until the owner answers, 60 s pass, or the prompt is closed."""
        done, answer = threading.Event(), [None]

        def build():
            top = theme.dialog(self.root, title)

            def finish(value):
                answer[0] = value
                done.set()
                if top.winfo_exists():
                    top.destroy()
            build_body(top)
            row = tk.Frame(top, bg=C["bg"])
            row.pack(pady=(12, 0))
            deny = ttk.Button(row, text="Deny", command=lambda: finish(None))
            deny.pack(side="left", padx=6)
            ttk.Button(row, text="Allow", style="Accent.TButton", command=lambda: finish(result())).pack(side="left")
            top.protocol("WM_DELETE_WINDOW", lambda: finish(None))
            deny.focus_set()
            self.prompts.append((top, finish))
        self.later(build)
        if not done.wait(host.CONFIRM_TTL):
            self.close_prompt()
        return answer[0]

    def confirm(self, info):
        self.close_prompt()
        chosen = {}

        def body(top):
            theme.label(top, f"Code accepted. Allow {info['name']} to connect?", 12, True).pack()
            theme.label(top, "Tick only what you want to share. Nothing is ticked for you.", color="muted").pack(pady=4)
            for key, text in core.PERMISSIONS.items():
                chosen[key] = tk.BooleanVar(master=top)
                ttk.Checkbutton(top, text=text, variable=chosen[key]).pack(anchor="w")
        return self._prompt("Approve session", body, lambda: {k for k, v in chosen.items() if v.get()})

    def ask(self, title, text):
        return bool(self._prompt(title, lambda top: theme.label(top, text, 11, wraplength=380).pack(), lambda: True))

    def close_prompt(self):
        def close():
            for top, finish in self.prompts:
                if finish:
                    finish(None)
                elif top.winfo_exists():
                    top.destroy()
            self.prompts.clear()
        self.later(close)

    def session_started(self, session):
        def show():
            self.session = session
            self.tray.show("Session started", f"{session.name} is connected to this PC")
            self.state.config(text=f"SESSION ACTIVE: {session.name} ({session.ip})", fg=C["crimson"])
            for key, var in self.vars.items():
                var.set(key in session.permissions)
                var.box.config(state="normal" if key in session.permissions else "disabled")
            self.banner = theme.dialog(self.root, "Session active")
            self.banner.geometry("+20+20")
            theme.label(self.banner, f"{session.name} is connected to this PC", 11, True, "crimson").pack()
            ttk.Button(self.banner, text="END SESSION NOW", style="Accent.TButton", command=self.end_all).pack(pady=6)
            self.banner.protocol("WM_DELETE_WINDOW", self.end_all)
        self.later(show)

    def session_ended(self, session, reason):
        def hide():
            self.session = None
            if getattr(self, "banner", None) and self.banner.winfo_exists():
                self.banner.destroy()
            self.state.config(text=f"No active session. Last one: {reason}", fg=C["ok"])
            for var in self.vars.values():
                var.set(False)
                var.box.config(state="disabled")
        self.later(hide)

    # --- owner actions ---
    def toggle(self, key):
        """Permissions can only be removed here. Adding one needs a new pairing."""
        if self.session and not self.vars[key].get():
            self.session.permissions.discard(key)
            self.vars[key].box.config(state="disabled")
            self.desktop.release()
            self.server.audit.add("permission_removed", permission=key)

    def end_all(self):
        self.close_prompt()
        threading.Thread(target=self.server.disconnect_all, daemon=True).start()

    def set_revoked(self, revoked):
        for device_id in self.devices.selection():
            fn = self.server.revoke if revoked else self.server.unrevoke
            threading.Thread(target=fn, args=(device_id,), daemon=True).start()

    def refresh(self):
        selected = self.devices.selection()
        self.devices.delete(*self.devices.get_children())
        for device_id, d in self.server.devices().items():
            self.devices.insert("", "end", iid=device_id, values=(
                d.get("name", "?"), d.get("ip", ""), d.get("last_session", ""),
                "Revoked" if d.get("revoked") else "Known"))
        self.devices.selection_set([i for i in selected if self.devices.exists(i)])
        self.log.delete(*self.log.get_children())
        for row in reversed(self.server.audit.tail(100)):
            extra = ", ".join(f"{k}={v}" for k, v in row.items() if k not in ("time", "event"))
            self.log.insert("", "end", values=(row["time"], row["event"], extra))
        self.root.after(3000, self.refresh)

    def discovery(self):
        import socket
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.bind(("", core.DISCOVERY_PORT))
            while True:
                data, addr = sock.recvfrom(256)
                if data == core.DISCOVERY_MESSAGE:
                    sock.sendto(f"CRIMSON_AGENT_V1|{platform.node()}|{core.AGENT_PORT}".encode(), addr)
        except OSError as exc:
            self.server.audit.add("discovery_error", error=str(exc))

    def quit(self):
        self.desktop.release()
        self.server.stop()
        self.tray.remove()
        self.root.destroy()


if __name__ == "__main__":
    root = tk.Tk()
    AgentApp(root)
    root.mainloop()
