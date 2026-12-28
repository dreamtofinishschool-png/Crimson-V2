"""One controller session: pairing dialogs, live view, input, files and power."""
import base64, io, os, queue, threading, time
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import client, core, theme
from theme import C


class Connection:
    def __init__(self, app, ip):
        self.app, self.ip = app, ip
        self.client = client.Client()
        self.status, self.permissions, self.metrics, self.os, self.rdp = "Connecting", set(), {}, "", ""
        self.jobs, self.outbox = queue.Queue(), queue.Queue()
        self.window = self.pairing = self.file = None
        self.closed, self.last_move, self.requested = False, 0, time.monotonic()
        threading.Thread(target=self.run, daemon=True).start()
        self.pump()

    # --- background threads ---
    def run(self):
        try:
            fingerprint, trusted = self.client.connect(self.ip)
            if self.closed:   # cancelled while connecting: send nothing
                return self.client.close()
            self.requested = time.monotonic()
            if not trusted:
                reply, done = [False], threading.Event()

                def ask():
                    reply[0] = messagebox.askyesno("Check identity", "Ask the owner to read the identity shown "
                        f"on their PC. Does it match this exactly?\n\n{core.pretty_fingerprint(fingerprint)}\n\n"
                        "(It also appears on their approval-code window.)")
                    done.set()
                # Show the code window on the target first so the owner can read the identity.
                self.client.request()
                self.jobs.put(ask)
                done.wait()
                if not reply[0]:
                    raise ConnectionError("Identity not confirmed")
            else:
                self.client.request()
            while not self.closed:
                got = self.client.receive(0.5)
                if got:
                    kind, value = got
                    self.jobs.put(lambda k=kind, v=value: self.handle(k, v))
        except Exception as exc:
            self.jobs.put(lambda text=str(exc): self.close(text))

    def sender(self):
        try:
            while not self.closed:
                try:
                    kind, values = self.outbox.get(timeout=0.5)
                except queue.Empty:
                    continue
                self.client.send(kind, **values)
        except Exception as exc:
            self.jobs.put(lambda text=str(exc): self.close(text))

    def send(self, kind, **values):
        if not self.closed:
            self.outbox.put((kind, values))

    # --- UI thread ---
    def pump(self):
        while not self.jobs.empty() and not self.closed:
            self.jobs.get()()
        if not self.closed:
            self.app.root.after(15, self.pump)

    def handle(self, kind, v):
        if kind == "frame":
            return self.show(v)
        t = v.get("type")
        if t == "code_required":
            self.ask_code(max(0, v["expires_in"] - (time.monotonic() - self.requested)))
        elif t == "bad_code":
            self.hint.config(text=f"Wrong code. {v['attempts_left']} attempts left", fg=C["crimson"])
        elif t == "waiting_for_owner":
            self.hint.config(text="Code accepted. Waiting for the owner to approve…", fg=C["ok"])
        elif t == "refused":
            self.close(v.get("reason", "Refused"))
        elif t == "ended":
            self.close(v.get("reason", "Session ended"))
        elif t == "approved":
            self.status, self.permissions = "Connected", set(v["permissions"])
            self.os, self.rdp = v.get("os", ""), v.get("rdp", "")
            self.app.remember(self.ip, os=self.os, rdp=self.rdp)
            if self.pairing:
                self.pairing.destroy()
            self.open_window()
            threading.Thread(target=self.sender, daemon=True).start()
            self.apply_settings()
            self.app.note(f"Session started with {self.ip}")
        elif t == "metrics":
            self.metrics = v
        elif t == "notice":
            self.app.note(f"{self.ip}: {v.get('text')}")
            self.info.config(text=v.get("text", ""))
        elif t == "file_accepted" and self.file:
            threading.Thread(target=self.upload, args=(self.file,), daemon=True).start()

    def ask_code(self, seconds):
        top = self.pairing = theme.dialog(self.app.root, "Approval code")
        theme.label(top, f"Enter the 6-digit code shown on {self.ip}", 11, True).pack()
        entry = ttk.Entry(top, width=10, justify="center", font=("Segoe UI", 22))
        entry.pack(pady=8)
        entry.focus_set()
        self.hint = theme.label(top, color="muted")
        self.hint.pack()
        left = theme.label(top, color="muted")
        left.pack()

        def submit(_=None):
            code = entry.get().strip()
            entry.delete(0, "end")
            if len(code) == 6 and code.isdigit():
                try:
                    self.client.send_code(code)
                except ConnectionError as exc:
                    self.close(str(exc))
        entry.bind("<Return>", submit)
        ttk.Button(top, text="Connect", style="Accent.TButton", command=submit).pack(pady=(8, 2))
        ttk.Button(top, text="Cancel", command=lambda: self.close("Cancelled")).pack()
        top.protocol("WM_DELETE_WINDOW", lambda: self.close("Cancelled"))
        end = time.time() + seconds

        def tick():
            if top.winfo_exists():
                left.config(text=f"Code expires in {max(0, int(end - time.time()))} s")
                top.after(500, tick)
        tick()

    def open_window(self):
        w = self.window = tk.Toplevel(self.app.root)
        w.title(f"SESSION ACTIVE: {self.ip}")
        w.geometry("1100x720")
        w.configure(bg=C["bg"])
        bar = self.bar = tk.Frame(w, bg=C["panel"], padx=8, pady=6)
        bar.pack(fill="x")
        theme.label(bar, f"● CONNECTED {self.ip}", 10, True, "crimson", "panel").pack(side="left")
        ttk.Button(bar, text="Disconnect", style="Accent.TButton", command=self.disconnect).pack(side="right")
        ttk.Button(bar, text="Fullscreen (F11)", command=self.fullscreen).pack(side="right", padx=4)
        if "files" in self.permissions:
            ttk.Button(bar, text="Send file", command=self.pick_file).pack(side="right")
        if "power" in self.permissions:
            for action in ("Shutdown", "Restart", "Lock"):
                ttk.Button(bar, text=action, command=lambda a=action.lower(): self.power(a)).pack(side="right", padx=2)
        self.fps, self.quality = tk.IntVar(value=10), tk.IntVar(value=60)
        for text, var, low, high in (("FPS", self.fps, 1, 30), ("Quality", self.quality, 20, 90)):
            scale = tk.Scale(bar, from_=low, to=high, variable=var, orient="horizontal", label=text,
                             length=110, bg=C["panel"], fg=C["fg"], highlightthickness=0)
            scale.pack(side="left", padx=6)
            scale.bind("<ButtonRelease-1>", lambda e: self.apply_settings())
        self.info = theme.label(w, "Input goes to the remote PC while this view has focus.", color="muted")
        self.info.pack(fill="x", side="bottom")
        self.view = tk.Label(w, bg="black", text="Waiting for screen (needs Screen viewing permission)", fg="white")
        self.view.pack(fill="both", expand=True)
        self.view.configure(takefocus=True)
        self.image_size = (1, 1)
        self.view.bind("<Motion>", lambda e: self.mouse(e, "move"))
        for n in (1, 2, 3):
            self.view.bind(f"<ButtonPress-{n}>", lambda e, b=n: self.mouse(e, "down", b))
            self.view.bind(f"<ButtonRelease-{n}>", lambda e, b=n: self.mouse(e, "up", b))
        self.view.bind("<MouseWheel>", lambda e: self.mouse(e, "wheel"))
        # tkinter's keycode is the Windows virtual-key code on a Windows controller.
        self.view.bind("<KeyPress>", lambda e: self.key(e, True))
        self.view.bind("<KeyRelease>", lambda e: self.key(e, False))
        self.view.bind("<FocusOut>", lambda e: self.send("release"))
        w.bind("<F11>", lambda e: self.fullscreen())
        w.protocol("WM_DELETE_WINDOW", self.disconnect)

    def show(self, data):
        from PIL import Image, ImageTk
        if not self.window:
            return
        try:
            image = Image.open(io.BytesIO(data))
            image.thumbnail((max(200, self.view.winfo_width() - 4), max(150, self.view.winfo_height() - 4)))
            self.photo = ImageTk.PhotoImage(image)
            self.image_size = image.size
            self.view.config(image=self.photo, text="")
        finally:
            self.send("ack")

    def mouse(self, e, action, button=None):
        if action == "down":
            self.view.focus_set()
        if "mouse" not in self.permissions:
            return
        if action == "move":
            if time.monotonic() - self.last_move < 0.03:
                return
            self.last_move = time.monotonic()
        width, height = self.image_size
        x = (e.x - (self.view.winfo_width() - width) / 2) / width
        y = (e.y - (self.view.winfo_height() - height) / 2) / height
        if 0 <= x <= 1 and 0 <= y <= 1:
            self.send("mouse", x=x, y=y, action=action, button=button,
                      delta=e.delta if action == "wheel" else 0)

    def key(self, e, down):
        if e.keysym == "F11":
            return
        if "keyboard" in self.permissions and os.name == "nt":
            self.send("key", vk=e.keycode, down=down)
        return "break"

    def apply_settings(self):
        self.send("settings", fps=self.fps.get(), quality=self.quality.get())

    def fullscreen(self):
        self.window.attributes("-fullscreen", not self.window.attributes("-fullscreen"))

    def power(self, action):
        if messagebox.askyesno("Power", f"Ask {self.ip} to {action}? The owner must approve it.", parent=self.window):
            self.send("power", action=action)

    def pick_file(self):
        path = filedialog.askopenfilename(parent=self.window)
        if path:
            size = os.path.getsize(path)
            if size > 100 * 1024 * 1024:
                return messagebox.showerror("File", "Limit is 100 MB", parent=self.window)
            self.file = path
            self.send("file_offer", name=os.path.basename(path), size=size)
            self.info.config(text="Waiting for the owner to accept the file…")

    def upload(self, path):
        with open(path, "rb") as f:
            while chunk := f.read(256 * 1024):
                while self.outbox.qsize() > 4 and not self.closed:
                    time.sleep(0.02)
                if self.closed:
                    return
                self.send("file_chunk", data=base64.b64encode(chunk).decode())
        self.send("file_end")

    def disconnect(self):
        if self.client.token:
            try:
                self.client.send("disconnect")
            except ConnectionError:
                pass
        self.close("Disconnected")

    def close(self, reason):
        if self.closed:
            return
        self.closed, self.status = True, "Not connected"
        self.client.close()
        for w in (self.pairing, self.window):
            if w is not None and w.winfo_exists():
                w.destroy()
        self.app.connection_closed(self, reason)
