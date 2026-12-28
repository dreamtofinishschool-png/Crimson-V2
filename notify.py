"""Windows system tray notifications. Does nothing on other systems."""
import ctypes, os


class Tray:
    def __init__(self, root):
        self.data = None
        if os.name != "nt":
            return
        from ctypes import wintypes as w

        class GUID(ctypes.Structure):
            _fields_ = [("a", w.DWORD), ("b", w.WORD), ("c", w.WORD), ("d", w.BYTE * 8)]

        class DATA(ctypes.Structure):
            _fields_ = [("cbSize", w.DWORD), ("hWnd", w.HWND), ("uID", w.UINT), ("uFlags", w.UINT),
                        ("uCallbackMessage", w.UINT), ("hIcon", w.HICON), ("szTip", w.WCHAR * 128),
                        ("dwState", w.DWORD), ("dwStateMask", w.DWORD), ("szInfo", w.WCHAR * 256),
                        ("uVersion", w.UINT), ("szInfoTitle", w.WCHAR * 64), ("dwInfoFlags", w.DWORD),
                        ("guidItem", GUID), ("hBalloonIcon", w.HICON)]

        self.shell = ctypes.windll.shell32
        user32 = ctypes.windll.user32
        user32.LoadIconW.restype = w.HICON
        user32.LoadIconW.argtypes = [w.HINSTANCE, ctypes.c_void_p]
        user32.GetParent.restype = w.HWND
        user32.GetParent.argtypes = [w.HWND]
        root.update_idletasks()
        data = DATA(cbSize=ctypes.sizeof(DATA), uID=1, uFlags=0x2 | 0x4, szTip="Crimson")
        data.hWnd = user32.GetParent(root.winfo_id()) or root.winfo_id()
        data.hIcon = user32.LoadIconW(None, 32512)
        if self.shell.Shell_NotifyIconW(0, ctypes.byref(data)):
            self.data = data

    def show(self, title, text):
        if self.data:
            self.data.uFlags, self.data.szInfoTitle, self.data.szInfo = 0x10, title[:63], text[:255]
            self.shell.Shell_NotifyIconW(1, ctypes.byref(self.data))

    def remove(self):
        if self.data:
            self.shell.Shell_NotifyIconW(2, ctypes.byref(self.data))
            self.data = None
