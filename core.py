"""Shared security and transport code. No UI in this file."""
import base64, hashlib, hmac, json, os, secrets, select, socket, ssl, struct, threading, time
import datetime as dt
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

AGENT_PORT, DISCOVERY_PORT = 8765, 8766
DISCOVERY_MESSAGE = b"CRIMSON_DISCOVER_V1"
PERMISSIONS = {"view": "Screen viewing", "mouse": "Mouse control", "keyboard": "Keyboard control",
               "monitor": "System monitoring", "files": "File transfer", "power": "Power management"}
MAX_PREAUTH, MAX_CONTROL, MAX_FRAME = 8 * 1024, 2 * 1024 * 1024, 16 * 1024 * 1024


def data_dir(role):
    base = Path(os.environ.get("CRIMSON_HOME") or Path.home() / ".crimson") / role
    base.mkdir(parents=True, exist_ok=True)
    return base


def load_json(path, default):
    try:
        return json.loads(Path(path).read_text("utf-8"))
    except (OSError, ValueError):
        return default


def save_json(path, value):
    tmp = Path(str(path) + ".tmp")
    tmp.write_text(json.dumps(value, indent=2), "utf-8")
    os.replace(tmp, path)


class Identity:
    """Long-lived EC key and self-signed certificate for one installation."""
    def __init__(self, folder):
        self.key_path, self.cert_path = Path(folder) / "key.pem", Path(folder) / "cert.pem"
        if not (self.key_path.exists() and self.cert_path.exists()):
            self._create()
        self.key = serialization.load_pem_private_key(self.key_path.read_bytes(), None)
        cert = x509.load_pem_x509_certificate(self.cert_path.read_bytes())
        self.fingerprint = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
        self.public = self.key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        self.device_id = hashlib.sha256(self.public).hexdigest()

    def _create(self):
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "crimson-device")])
        now = dt.datetime.now(dt.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - dt.timedelta(days=1))
                .not_valid_after(now + dt.timedelta(days=3650)).sign(key, hashes.SHA256()))
        fd = os.open(self.key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
        self.cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))

    def sign(self, data):
        return base64.b64encode(self.key.sign(data, ec.ECDSA(hashes.SHA256()))).decode()


def verify_device(public_b64, signature_b64, data):
    """Return the device id if the signature is valid, otherwise raise."""
    public = base64.b64decode(public_b64, validate=True)
    key = serialization.load_der_public_key(public)
    key.verify(base64.b64decode(signature_b64, validate=True), data, ec.ECDSA(hashes.SHA256()))
    return hashlib.sha256(public).hexdigest()


def pretty_fingerprint(fp):
    return " ".join(fp[i:i + 4] for i in range(0, 16, 4)).upper()


class OneTimeCode:
    """6 digits, salted hash only, single use, limited attempts."""
    def __init__(self, ttl=60, attempts=3, clock=time.monotonic):
        self.clock, self.expires, self.left = clock, clock() + ttl, attempts
        self.plain = f"{secrets.randbelow(10**6):06d}"   # cleared after first display
        self.salt = secrets.token_bytes(16)
        self.digest = self._hash(self.plain)

    def _hash(self, code):
        return hashlib.pbkdf2_hmac("sha256", code.encode(), self.salt, 20000)

    def take_for_display(self):
        code, self.plain = self.plain, None
        return code

    def check(self, code):
        if self.left <= 0 or self.clock() >= self.expires:
            return False
        self.left -= 1
        ok = hmac.compare_digest(self.digest, self._hash(str(code)))
        if ok:
            self.left = 0
        return ok


class RateLimiter:
    def __init__(self, limit=5, window=600, clock=time.monotonic):
        self.limit, self.window, self.clock, self.failures = limit, window, clock, {}
        self.lock = threading.Lock()

    def blocked(self, key):
        with self.lock:
            now = self.clock()
            recent = [t for t in self.failures.get(key, []) if now - t < self.window]
            self.failures[key] = recent
            return len(recent) >= self.limit

    def fail(self, key):
        with self.lock:
            self.failures.setdefault(key, []).append(self.clock())


class AuditLog:
    def __init__(self, path):
        self.path, self.lock = Path(path), threading.Lock()

    def add(self, event, **details):
        row = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), "event": event, **details}
        with self.lock, self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(row) + "\n")

    def tail(self, count=300):
        try:
            lines = self.path.read_text("utf-8").splitlines()[-count:]
        except OSError:
            return []
        rows = []
        for line in lines:
            try:
                rows.append(json.loads(line))
            except ValueError:
                pass
        return rows


class Channel:
    """Length-prefixed messages over TLS, safe for one reader and many writers."""
    def __init__(self, sock):
        sock.setblocking(False)
        self.sock, self.buffer = sock, bytearray()
        self.lock, self.send_lock, self.closed = threading.Lock(), threading.Lock(), False
        self.limit = MAX_PREAUTH

    def send(self, message=None, frame=None, timeout=15):
        kind, body = (b"F", frame) if frame is not None else (b"J", json.dumps(message).encode())
        data = memoryview(struct.pack("!IB", len(body), kind[0]) + body)
        end = time.monotonic() + timeout
        with self.send_lock:
            while data:
                if self.closed or time.monotonic() > end:
                    self.close()
                    raise ConnectionError("send failed")
                try:
                    with self.lock:
                        data = data[self.sock.send(data[:65536]):]
                except ssl.SSLWantReadError:
                    select.select([self.sock], [], [], 0.05)
                except (ssl.SSLWantWriteError, BlockingIOError):
                    select.select([], [self.sock], [], 0.05)

    def receive(self, timeout=None):
        """Return (kind, value), or None on timeout. Raises ConnectionError when closed."""
        end = None if timeout is None else time.monotonic() + timeout
        while True:
            if len(self.buffer) >= 5:
                size, kind = struct.unpack("!IB", self.buffer[:5])
                if size > self.limit:
                    raise ConnectionError("message too large")
                if len(self.buffer) >= 5 + size:
                    body = bytes(self.buffer[5:5 + size])
                    del self.buffer[:5 + size]
                    if kind == ord("F"):
                        return "frame", body
                    try:
                        value = json.loads(body)
                    except ValueError:
                        raise ConnectionError("bad message")
                    if not isinstance(value, dict):
                        raise ConnectionError("bad message")
                    return "json", value
            if self.closed:
                raise ConnectionError("closed")
            try:
                with self.lock:
                    chunk = self.sock.recv(65536)
                if not chunk:
                    raise ConnectionError("closed by peer")
                self.buffer += chunk
                continue
            except (ssl.SSLWantReadError, ssl.SSLWantWriteError, BlockingIOError):
                pass
            except (OSError, ValueError) as exc:
                raise ConnectionError(str(exc))
            if end is not None and time.monotonic() >= end:
                return None
            try:
                select.select([self.sock], [], [], 0.05)
            except (OSError, ValueError):
                raise ConnectionError("closed")

    def close(self):
        if not self.closed:
            self.closed = True
            try:
                self.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self.sock.close()
