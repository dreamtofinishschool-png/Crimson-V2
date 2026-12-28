"""Controller dashboard."""
import ipaddress, socket, threading, time, queue
import tkinter as tk
from tkinter import ttk, messagebox, simpledialog
import psutil
import core, theme, rdp, alerts, notify, netutil
from theme import C
from viewer import Connection

PAGES = ("Dashboard", "Connected Devices", "Automation", "Security Center", "Session History")


class Dashboard:
    def __init__(self, root):
        self.root, self.jobs = root, queue.Queue()
        self.folder = core.data_dir("controller")
        self.settings = core.load_json(self.folder / "settings.json", {"theme": "dark", "widgets": {}})
        self.devices = core.load_json(self.folder / "enrolled.json", {})
        self.history = core.AuditLog(self.folder / "history.jsonl")
        self.connections, self.notes, self.scanning = {}, [], False
        self.alerts, self.tray = alerts.Alerts(), notify.Tray(root)
        self.rules = {**alerts.DEFAULTS, **self.settings.get("alerts", {})}
        root.protocol("WM_DELETE_WINDOW", self.quit)
        self.net = (time.monotonic(), psutil.net_io_counters())
        self.search, self.filter = tk.StringVar(), tk.StringVar(value="All")
        root.title("Crimson Network Manager Pro v7")
        root.geometry("1120x720")
        self.build("Dashboard")
        self.pump()
        self.tick()
        self.auto_scan()

    def build(self, page):
        self.page = page
        theme.apply(self.root, self.settings["theme"])
        for child in self.root.winfo_children():
            if not isinstance(child, tk.Toplevel):
                child.destroy()
        side = tk.Frame(self.root, bg=C["panel"], padx=10, pady=14)
        side.pack(side="left", fill="y")
        theme.label(side, "CRIMSON", 20, True, "crimson", "panel").pack()
        theme.label(side, "Network Manager Pro v7", color="muted", bg="panel").pack(pady=(0, 14))
        for name in PAGES:
            ttk.Button(side, text=name, width=22, style="Accent.TButton" if name == page else "TButton",
                       command=lambda n=name: self.build(n)).pack(pady=2)
        ttk.Button(side, text="Light / dark", width=22, command=self.toggle_theme).pack(side="bottom")
        ttk.Button(side, text="DISCONNECT ALL", width=22, style="Accent.TButton",
                   command=self.disconnect_all).pack(side="bottom", pady=8)
        body = tk.Frame(self.root, bg=C["bg"], padx=18, pady=14)
        body.pack(fill="both", expand=True)
        theme.label(body, page, 17, True).pack(anchor="w", pady=(0, 8))
        self.table = self.cards = None
        if page == "Dashboard":
            self.build_dashboard(body)
        if page in ("Dashboard", "Connected Devices"):
            self.build_devices(body)
        elif page == "Automation":
            self.build_automation(body)
        elif page == "Security Center":
            self.build_security(body)
        else:
            self.build_history(body)
        self.refresh()

    def build_dashboard(self, body):
        options = tk.Frame(body, bg=C["bg"])
        options.pack(anchor="w")
        theme.label(options, "Widgets:", color="muted").pack(side="left")
        for name in ("Overview", "This PC", "Selected PC", "Notifications"):
            var = tk.BooleanVar(value=self.settings["widgets"].get(name, True))
            ttk.Checkbutton(options, text=name, variable=var,
                            command=lambda n=name, v=var: self.set_widget(n, v.get())).pack(side="left", padx=5)
        grid = tk.Frame(body, bg=C["bg"])
        grid.pack(fill="x", pady=8)
        self.cards = {}
        shown = [n for n in ("Overview", "This PC", "Selected PC", "Notifications")
                 if self.settings["widgets"].get(n, True)]
        for i, name in enumerate(shown):
            card = tk.Frame(grid, bg=C["card"], padx=12, pady=10)
            card.grid(row=i // 2, column=i % 2, sticky="nsew", padx=4, pady=4)
            grid.columnconfigure(i % 2, weight=1, uniform="c")
            theme.label(card, name, 11, True, "crimson", "card").pack(anchor="w")
            self.cards[name] = theme.label(card, bg="card", justify="left", anchor="w", wraplength=380)
            self.cards[name].pack(anchor="w", fill="x")

    def build_devices(self, body):
        bar = tk.Frame(body, bg=C["bg"])
        bar.pack(fill="x", pady=4)
        theme.label(bar, "Search").pack(side="left")
        entry = ttk.Entry(bar, textvariable=self.search, width=24)
        entry.pack(side="left", padx=6)
        entry.bind("<KeyRelease>", lambda e: self.refresh())
        box = ttk.Combobox(bar, textvariable=self.filter, values=("All", "Online", "Offline", "Connected"),
                           state="readonly", width=12)
        box.pack(side="left")
        box.bind("<<ComboboxSelected>>", lambda e: self.refresh())
        buttons = tk.Frame(body, bg=C["bg"])
        buttons.pack(side="bottom", fill="x", pady=8)
        for text, command, style in (
                ("Connect to PC", self.connect, "Accent.TButton"), ("Refresh", self.scan, "TButton"),
                ("Add by IP", self.enroll, "TButton"), ("Remove", self.remove, "TButton"),
                ("Forget identity", self.forget, "TButton"), ("Check Remote Desktop", self.check_rdp, "TButton"),
                ("Open Remote Desktop", self.open_rdp, "TButton")):
            ttk.Button(buttons, text=text, command=command, style=style).pack(side="left", padx=(0, 6))
        self.table = theme.table(body, [("Hostname", 150), ("IP", 120), ("Status", 80), ("Session", 110),
                                        ("OS", 160), ("Last seen", 130)])
        self.table.pack(fill="both", expand=True)

    def build_automation(self, body):
        theme.label(body, "Alerts show a notification. They never control another computer.",
                    color="muted").pack(anchor="w", pady=(0, 8))
        enabled = tk.BooleanVar(value=self.rules["enabled"])
        offline = tk.BooleanVar(value=self.rules["offline"])
        ttk.Checkbutton(body, text="Alerts on", variable=enabled).pack(anchor="w")
        ttk.Checkbutton(body, text="Tell me when a computer goes offline", variable=offline).pack(anchor="w")
        entries = {}
        for key in ("cpu", "ram", "disk"):
            row = tk.Frame(body, bg=C["bg"])
            row.pack(anchor="w", pady=3)
            theme.label(row, f"Alert when {key.upper()} reaches (%)", width=30, anchor="w").pack(side="left")
            entries[key] = ttk.Entry(row, width=6)
            entries[key].insert(0, str(self.rules[key]))
            entries[key].pack(side="left")

        def save():
            try:
                values = {k: int(e.get()) for k, e in entries.items()}
                if not all(1 <= v <= 100 for v in values.values()):
                    raise ValueError
            except ValueError:
                return messagebox.showerror("Automation", "Use whole numbers from 1 to 100.")
            self.rules.update(values, enabled=enabled.get(), offline=offline.get())
            self.settings["alerts"] = self.rules
            core.save_json(self.folder / "settings.json", self.settings)
            self.note("Alert rules saved")
        ttk.Button(body, text="Save rules", style="Accent.TButton", command=save).pack(anchor="w", pady=10)

    def build_security(self, body):
        text = ("• TLS encryption; each computer's identity is checked once, then pinned.\n"
                "• 6-digit code: one use, 60 seconds, 3 attempts, stored only as a salted hash.\n"
                "• The target owner approves every session and chooses permissions.\n"
                "• Session token expires after 30 minutes; replayed messages end the session.\n"
                "• File transfers and power actions each need their own approval.\n"
                "• Revoking devices and the full audit log are on the target, in the Agent window.\n\n"
                f"This controller's identity: {core.pretty_fingerprint(core.Identity(self.folder).fingerprint)}")
        theme.label(body, text, 11, justify="left").pack(anchor="w")

    def build_history(self, body):
        t = theme.table(body, [("Time", 160), ("Event", 640)])
        t.pack(fill="both", expand=True)
        for row in reversed(self.history.tail()):
            t.insert("", "end", values=(row["time"], row["event"]))

    # --- actions ---
    def toggle_theme(self):
        self.settings["theme"] = "light" if self.settings["theme"] == "dark" else "dark"
        core.save_json(self.folder / "settings.json", self.settings)
        self.build(self.page)

    def set_widget(self, name, value):
        self.settings["widgets"][name] = value
        core.save_json(self.folder / "settings.json", self.settings)
        self.build(self.page)

    def note(self, text):
        self.history.add(text)
        self.notes = [f"{time.strftime('%H:%M')}  {text}"] + self.notes[:4]

    def save_devices(self):
        core.save_json(self.folder / "enrolled.json", self.devices)

    def remember(self, ip, **values):
        self.devices.setdefault(ip, {"name": ip}).update(values)
        self.save_devices()

    def selected(self):
        chosen = self.table.selection() if self.table else ()
        if not chosen:
            messagebox.showinfo("Select a computer", "Select a computer first.")
            return None
        return chosen[0]

    def connect(self):
        ip = self.selected()
        if ip and ip not in self.connections:
            self.note(f"Connection requested: {ip}")
            self.connections[ip] = Connection(self, ip)
            self.refresh()

    def connection_closed(self, connection, reason):
        self.connections.pop(connection.ip, None)
        self.note(f"{connection.ip}: {reason}")
        self.refresh()
        if reason not in ("Disconnected", "Cancelled"):
            messagebox.showinfo("Crimson", f"{connection.ip}: {reason}")

    def quit(self):
        self.disconnect_all()
        self.tray.remove()
        self.root.destroy()

    def disconnect_all(self):
        for connection in list(self.connections.values()):
            connection.disconnect()

    def enroll(self):
        text = simpledialog.askstring("Add computer", "IP address on your network:")
        if not text:
            return
        try:
            address = ipaddress.ip_address(text.strip())
            if not address.is_private:
                raise ValueError
        except ValueError:
            return messagebox.showerror("Add computer", "Enter a private LAN IP, such as 192.168.1.104")
        self.remember(str(address))
        self.scan()

    def remove(self):
        ip = self.selected()
        if ip and ip not in self.connections:
            self.devices.pop(ip, None)
            self.save_devices()
            self.refresh()

    def forget(self):
        ip = self.selected()
        if ip and messagebox.askyesno("Forget identity", f"Forget the saved identity of {ip}? "
                                      "You will need to compare it again."):
            from client import Client
            Client().forget(ip)

    def check_rdp(self):
        ip = self.selected()
        if ip:
            known = self.devices[ip].get("rdp")

            def work():
                text = rdp.diagnose(ip, known)
                self.jobs.put(lambda: messagebox.showinfo(f"Remote Desktop: {ip}", text))
            threading.Thread(target=work, daemon=True).start()

    def open_rdp(self):
        ip = self.selected()
        if ip:
            def work():
                try:
                    with socket.create_connection((ip, 3389), timeout=2):
                        pass
                except OSError:
                    text = rdp.diagnose(ip, self.devices.get(ip, {}).get("rdp"))
                    return self.jobs.put(lambda: messagebox.showwarning("Remote Desktop unavailable", text))
                import subprocess
                subprocess.Popen(["mstsc.exe", f"/v:{ip}"])
            threading.Thread(target=work, daemon=True).start()

    # --- discovery and refresh ---
    def scan(self):
        if not self.scanning:
            self.scanning = True
            threading.Thread(target=self.scan_worker, args=(list(self.devices),), daemon=True).start()

    def scan_worker(self, known):
        found = {}
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                sock.settimeout(0.3)
                for target in [*netutil.broadcast_addresses(), *known]:
                    try:
                        sock.sendto(core.DISCOVERY_MESSAGE, (target, core.DISCOVERY_PORT))
                    except OSError:
                        pass
                end = time.time() + 2
                while time.time() < end:
                    try:
                        data, addr = sock.recvfrom(1024)
                    except (socket.timeout, ConnectionResetError):
                        continue
                    parts = data.decode("utf-8", "replace").split("|")
                    if len(parts) >= 3 and parts[0] == "CRIMSON_AGENT_V1":
                        found[addr[0]] = parts[1][:60]
        finally:
            self.jobs.put(lambda: self.scanned(found))

    def scanned(self, found):
        self.scanning = False
        now = time.time()
        for ip, name in found.items():
            entry = self.devices.setdefault(ip, {})
            if not entry.get("online"):
                self.note(f"{name} ({ip}) is online")
            entry.update(name=name, online=True, seen=now)
        for ip, entry in self.devices.items():
            if ip not in found and entry.get("online") and now - entry.get("seen", 0) > 20:
                entry["online"] = False
                self.note(f"{entry.get('name', ip)} went offline")
                if self.rules["enabled"] and self.rules["offline"]:
                    self.tray.show("Computer offline", f"{entry.get('name', ip)} ({ip})")
        self.save_devices()
        self.refresh()

    def auto_scan(self):
        self.scan()
        self.root.after(10000, self.auto_scan)

    def refresh(self):
        if not self.table:
            return
        chosen = self.table.selection()
        self.table.delete(*self.table.get_children())
        needle, mode = self.search.get().lower(), self.filter.get()
        for ip, d in self.devices.items():
            online = "Online" if d.get("online") else "Offline"
            session = self.connections[ip].status if ip in self.connections else "—"
            if needle not in f"{d.get('name', '')} {ip}".lower():
                continue
            if (mode in ("Online", "Offline") and mode != online) or (mode == "Connected" and session != "Connected"):
                continue
            seen = time.strftime("%d %b %H:%M:%S", time.localtime(d["seen"])) if d.get("seen") else "never"
            self.table.insert("", "end", iid=ip, values=(d.get("name", ip), ip, online, session,
                                                         d.get("os", ""), seen))
        self.table.selection_set([i for i in chosen if self.table.exists(i)])

    def tick(self):
        then, old = self.net
        now, new = time.monotonic(), psutil.net_io_counters()
        self.net = (now, new)
        span = max(now - then, 0.1)
        local = dict(cpu=psutil.cpu_percent(), ram=psutil.virtual_memory().percent,
                     disk=psutil.disk_usage("/").percent,
                     up=(new.bytes_sent - old.bytes_sent) / span, down=(new.bytes_recv - old.bytes_recv) / span)
        watched = [("This PC", local)] + [(ip, c.metrics) for ip, c in self.connections.items() if c.metrics]
        for name, metrics in watched:
            for message in self.alerts.check(name, metrics, self.rules):
                self.note(message)
                self.tray.show("Crimson alert", message)
        if self.cards:
            def show(m):
                health = "Needs attention" if max(m["cpu"], m["ram"], m["disk"]) >= 90 else "Healthy"
                return (f"CPU {m['cpu']:.0f}%   RAM {m['ram']:.0f}%   Disk {m['disk']:.0f}%\n"
                        f"Up {m['up'] / 1024:.0f} KB/s   Down {m['down'] / 1024:.0f} KB/s\n{health}")
            chosen = self.table.selection() if self.table else ()
            remote = self.connections.get(chosen[0]) if chosen else None
            online = sum(bool(d.get("online")) for d in self.devices.values())
            texts = {"Overview": f"{online} online of {len(self.devices)} computers\n"
                                 f"{len(self.connections)} active or pending connections",
                     "This PC": show(local),
                     "Selected PC": show(remote.metrics) if remote and remote.metrics else
                                    "Connect with System monitoring permission to see this.",
                     "Notifications": "\n".join(self.notes) or "Nothing yet"}
            for name, widget in self.cards.items():
                widget.config(text=texts[name])
        self.root.after(1000, self.tick)

    def pump(self):
        while not self.jobs.empty():
            self.jobs.get()()
        self.root.after(100, self.pump)


if __name__ == "__main__":
    root = tk.Tk()
    Dashboard(root)
    root.mainloop()
