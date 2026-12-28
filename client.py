"""Controller-side connection. No UI in this file."""
import base64, hashlib, platform, socket, ssl, threading
from pathlib import Path
import core


class Client:
    def __init__(self, folder=None):
        self.folder = Path(folder or core.data_dir("controller"))
        self.identity = core.Identity(self.folder)
        self.channel, self.token, self.sequence = None, None, 0
        self.lock = threading.Lock()

    def connect(self, host, port=core.AGENT_PORT):
        """Open TLS. Returns (fingerprint, already_trusted). Nothing secret is sent yet."""
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE   # identity is pinned by fingerprint below
        sock = socket.create_connection((host, port), timeout=8)
        try:
            tls = context.wrap_socket(sock)
        except Exception:
            sock.close()
            raise
        self.fingerprint = hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()
        self.host = host
        self.channel = core.Channel(tls)
        self.channel.limit = core.MAX_FRAME
        pinned = core.load_json(self.folder / "pinned.json", {})
        if host in pinned and pinned[host] != self.fingerprint:
            self.close()
            raise ConnectionError("This computer's identity has CHANGED. Connection blocked. If you "
                                  "reinstalled the agent, use 'Forget identity' and compare it again.")
        kind, hello = self.channel.receive(8) or (None, {})
        if kind != "json" or hello.get("type") != "hello":
            raise ConnectionError("Not a Crimson v7 agent")
        self.hello = hello
        return self.fingerprint, host in pinned

    def request(self):
        nonce = base64.b64decode(self.hello["nonce"])
        self.channel.send({"type": "request", "name": platform.node(),
                           "public": base64.b64encode(self.identity.public).decode(),
                           "signature": self.identity.sign(nonce + self.fingerprint.encode())})

    def send_code(self, code):
        self.channel.send({"type": "code", "code": code})

    def receive(self, timeout=None):
        got = self.channel.receive(timeout)
        if got and got[0] == "json" and got[1].get("type") == "approved":
            self.token, self.sequence = got[1]["token"], 0
            pinned = core.load_json(self.folder / "pinned.json", {})
            pinned[self.host] = self.fingerprint
            core.save_json(self.folder / "pinned.json", pinned)
        return got

    def forget(self, host):
        pinned = core.load_json(self.folder / "pinned.json", {})
        pinned.pop(host, None)
        core.save_json(self.folder / "pinned.json", pinned)

    def send(self, kind, **values):
        if not self.token:
            return
        with self.lock:   # sequence numbers must reach the wire in order
            self.sequence += 1
            self.channel.send({"type": kind, "token": self.token, "seq": self.sequence, **values})

    def close(self):
        if self.channel:
            self.channel.close()
        self.token = None
