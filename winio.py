"""Windows screen capture, input, power and metrics."""
import ctypes, io, os, subprocess, time
import psutil
import rdp

WINDOWS = os.name == "nt"
if WINDOWS:
    from ctypes import wintypes
    user32 = ctypes.windll.user32
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
    except Exception:
        user32.SetProcessDPIAware()
    user32.WindowFromPoint.argtypes = [wintypes.POINT]
    user32.WindowFromPoint.restype = wintypes.HWND
    user32.GetForegroundWindow.restype = wintypes.HWND
    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]

    ULONG_PTR = ctypes.c_size_t

    class MOUSEINPUT(ctypes.Structure):
        _fields_ = [("dx", wintypes.LONG), ("dy", wintypes.LONG), ("mouseData", wintypes.DWORD),
                    ("dwFlags", wintypes.DWORD), ("time", wintypes.DWORD), ("dwExtraInfo", ULONG_PTR)]

    class KEYBDINPUT(ctypes.Structure):
        _fields_ = [("wVk", wintypes.WORD), ("wScan", wintypes.WORD), ("dwFlags", wintypes.DWORD),
                    ("time", wintypes.DWORD), ("dwExtraInfo", ULONG_PTR)]

    class _UNION(ctypes.Union):
        _fields_ = [("mi", MOUSEINPUT), ("ki", KEYBDINPUT)]

    class INPUT(ctypes.Structure):
        _fields_ = [("type", wintypes.DWORD), ("u", _UNION)]

BUTTONS = {1: (0x0002, 0x0004), 2: (0x0020, 0x0040), 3: (0x0008, 0x0010)}
EXTENDED = set(range(33, 47)) | {91, 92, 93, 111, 163, 165}


def is_own_window(hwnd):
    pid = wintypes.DWORD()
    user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
    return pid.value == os.getpid()


class Desktop:
    def __init__(self):
        self.held_keys, self.held_buttons = set(), set()
        self.last_net = (time.monotonic(), psutil.net_io_counters())

    def capture(self, quality):
        from PIL import ImageGrab
        image = ImageGrab.grab()
        image.thumbnail((1920, 1080))
        out = io.BytesIO()
        image.convert("RGB").save(out, "JPEG", quality=quality)
        return out.getvalue()

    def _emit(self, kind, part):
        item = INPUT(type=kind)
        setattr(item.u, "mi" if kind == 0 else "ki", part)
        user32.SendInput(1, ctypes.byref(item), ctypes.sizeof(INPUT))

    def _button(self, button, down):
        self._emit(0, MOUSEINPUT(0, 0, 0, BUTTONS[button][0 if down else 1], 0, 0))

    def mouse(self, msg):
        """Remote input can never click the agent's own windows (approvals, End button)."""
        x = min(1.0, max(0.0, float(msg["x"])))
        y = min(1.0, max(0.0, float(msg["y"])))
        px = int(x * (user32.GetSystemMetrics(0) - 1))
        py = int(y * (user32.GetSystemMetrics(1) - 1))
        if is_own_window(user32.WindowFromPoint(wintypes.POINT(px, py))):
            return self.release()
        user32.SetCursorPos(px, py)
        action, button = msg.get("action"), msg.get("button")
        if action in ("down", "up") and button in BUTTONS:
            self._button(button, action == "down")
            (self.held_buttons.add if action == "down" else self.held_buttons.discard)(button)
        elif action == "wheel":
            delta = max(-1200, min(1200, int(msg.get("delta", 0))))
            self._emit(0, MOUSEINPUT(0, 0, delta & 0xFFFFFFFF, 0x0800, 0, 0))

    def _key(self, vk, down):
        flags = (0 if down else 0x0002) | (0x0001 if vk in EXTENDED else 0)
        self._emit(1, KEYBDINPUT(vk, user32.MapVirtualKeyW(vk, 0), flags, 0, 0))

    def key(self, msg):
        vk, down = int(msg.get("vk", 0)), bool(msg.get("down"))
        if not 0 < vk < 255:
            return
        if down and is_own_window(user32.GetForegroundWindow()):
            return self.release()
        self._key(vk, down)
        (self.held_keys.add if down else self.held_keys.discard)(vk)

    def release(self):
        if not WINDOWS:
            return
        for vk in list(self.held_keys):
            self._key(vk, False)
        for button in list(self.held_buttons):
            self._button(button, False)
        self.held_keys.clear()
        self.held_buttons.clear()

    def power(self, action):
        if action == "lock":
            user32.LockWorkStation()
        else:   # 30 second delay: the owner can run "shutdown /a" to abort
            subprocess.run(["shutdown", "/r" if action == "restart" else "/s", "/t", "30"], check=False)

    def metrics(self):
        then, old = self.last_net
        now, new = time.monotonic(), psutil.net_io_counters()
        self.last_net = (now, new)
        span = max(now - then, 0.1)
        disk = os.environ.get("SystemDrive", "") + os.sep
        return {"cpu": psutil.cpu_percent(), "ram": psutil.virtual_memory().percent,
                "disk": psutil.disk_usage(disk).percent,
                "up": int((new.bytes_sent - old.bytes_sent) / span),
                "down": int((new.bytes_recv - old.bytes_recv) / span)}

    def rdp_status(self):
        return rdp.local_status()


def panic_pressed():
    """Ctrl+Alt+F12 ends the session."""
    return WINDOWS and all(user32.GetAsyncKeyState(vk) & 0x8000 for vk in (0x11, 0x12, 0x7B))
