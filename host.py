"""Target-computer session server. Every decision is delegated to the owner via `ui`."""
import base64, hashlib, os, platform, queue, re, secrets, socket, ssl, threading, time
from pathlib import Path
import core

CODE_TTL, CONFIRM_TTL, SESSION_TTL = 60, 60, 30 * 60
MAX_FILE = 100 * 1024 * 1024
POWER = ("lock", "restart", "shutdown")


def safe_name(name):
    name = re.sub(r"[^A-Za-z0-9 ._-]", "_", str(name).replace("\\", "/").split("/")[-1])
    name = name.strip(" .")[:120] or "file"
    if re.fullmatch(r"(?i)(con|prn|aux|nul|com\d|lpt\d)(\..*)?", name):
        name = "_" + name
    return name


class Session:
    def __init__(self, server, channel, device_id, name, ip):
        self.server, self.channel, self.device_id, self.name, self.ip = server, channel, device_id, name, ip
        self.token, self.permissions, self.sequence = secrets.token_urlsafe(32), set(), 0
        self.expires = time.monotonic() + SESSION_TTL
        self.alive, self.frame_pending = True, False
        self.fps, self.quality, self.upload = 10, 60, None

    def end(self, reason):
        if not self.alive:
            return
        self.alive = False
        try:
            self.channel.send({"type": "ended", "reason": reason}, timeout=2)
        except ConnectionError:
            pass
        self.channel.close()


class HostServer:
    """ui must provide: show_code(request), confirm(request)->set|None, ask(title,text)->bool,
    close_prompt(), session_started(session), session_ended(session, reason).
    desktop must provide: capture(quality)->bytes, mouse(msg), key(msg), release(), power(action),
    metrics()->dict, rdp_status()->str."""
    def __init__(self, ui, desktop, folder=None, port=core.AGENT_PORT):
        self.folder = Path(folder or core.data_dir("agent"))
        self.identity = core.Identity(self.folder)
        self.audit = core.AuditLog(self.folder / "audit.jsonl")
        self.ui, self.desktop, self.port = ui, desktop, port
        self.limiter = core.RateLimiter()
        self.global_limiter = core.RateLimiter(limit=15)
        self.busy, self.slots = threading.Lock(), threading.Semaphore(8)
        self.session, self.pending, self.running = None, None, False
        self.inbox = Path.home() / "CrimsonReceived"

    # ---- device authorisation ----
    def devices(self):
        return core.load_json(self.folder / "devices.json", {})

    def set_device(self, device_id, **values):
        devices = self.devices()
        devices.setdefault(device_id, {}).update(values)
        core.save_json(self.folder / "devices.json", devices)

    def revoke(self, device_id):
        self.set_device(device_id, revoked=True)
        self.audit.add("device_revoked", device=device_id[:12])
        if self.session and self.session.device_id == device_id:
            self.session.end("Authorisation revoked")

    def unrevoke(self, device_id):
        self.set_device(device_id, revoked=False)
        self.audit.add("device_unblocked", device=device_id[:12])

    def disconnect_all(self):
        self.cancel_pending()
        if self.session:
            self.session.end("Ended by the computer owner")

    def cancel_pending(self):
        if self.pending:
            self.pending.close()

    # ---- network ----
    def start(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(self.identity.cert_path, self.identity.key_path)
        self.listener = socket.socket()
        if os.name != "nt":
            self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("", self.port))
        self.port = self.listener.getsockname()[1]
        self.listener.listen(5)
        self.running = True
        threading.Thread(target=self._accept, args=(context,), daemon=True).start()

    def stop(self):
        self.running = False
        self.disconnect_all()
        self.listener.close()

    def _accept(self, context):
        while self.running:
            try:
                sock, addr = self.listener.accept()
            except OSError:
                return
            if not self.slots.acquire(blocking=False):
                sock.close()
                continue
            threading.Thread(target=self._serve, args=(context, sock, addr[0]), daemon=True).start()

    def _serve(self, context, sock, ip):
        channel = None
        try:
            sock.settimeout(8)
            channel = core.Channel(context.wrap_socket(sock, server_side=True))
            self._handshake(channel, ip)
        except Exception as exc:   # one bad client must never stop the agent
            self.audit.add("connection_error", ip=ip, error=type(exc).__name__)
        finally:
            if channel:
                channel.close()
            else:
                sock.close()
            self.slots.release()

    def _refuse(self, channel, ip, reason):
        self.audit.add("refused", ip=ip, reason=reason)
        try:
            channel.send({"type": "refused", "reason": reason}, timeout=2)
            time.sleep(0.1)
        except ConnectionError:
            pass

    def _wait(self, channel, work, timeout):
        """Run an owner prompt while watching for cancel, disconnect or timeout."""
        answer = queue.Queue()
        threading.Thread(target=lambda: answer.put(work()), daemon=True).start()
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            try:
                return answer.get_nowait()
            except queue.Empty:
                pass
            message = channel.receive(0.05)
            if message:   # anything sent while waiting means cancel
                raise ConnectionError("cancelled")
        return None

    def _handshake(self, channel, ip):
        nonce = secrets.token_bytes(32)
        channel.send({"type": "hello", "version": 7, "name": platform.node(),
                      "nonce": base64.b64encode(nonce).decode()})
        got = channel.receive(10)
        if not got or got[0] != "json" or got[1].get("type") != "request":
            return
        request = got[1]
        try:
            device_id = core.verify_device(request["public"], request["signature"],
                                           nonce + self.identity.fingerprint.encode())
        except Exception:
            self.limiter.fail(ip)
            return self._refuse(channel, ip, "Device identity check failed")
        name = re.sub(r"[^\w .-]", "", str(request.get("name", "")))[:60] or "Unknown computer"
        if self.devices().get(device_id, {}).get("revoked"):
            return self._refuse(channel, ip, "This device has been revoked")
        if self.limiter.blocked(ip) or self.global_limiter.blocked("all"):
            return self._refuse(channel, ip, "Too many failed attempts. Try again later")
        if not self.busy.acquire(blocking=False):
            return self._refuse(channel, ip, "Another request or session is active")
        session, approved, reason = None, False, "Connection ended"
        try:
            self.pending = channel
            code = core.OneTimeCode(CODE_TTL)
            info = {"name": name, "ip": ip, "id": device_id, "code": code.take_for_display(),
                    "ttl": CODE_TTL, "fingerprint": self.identity.fingerprint}
            self.audit.add("pairing_requested", ip=ip, computer=name, device=device_id[:12])
            self.ui.show_code(info)
            del info["code"]
            channel.send({"type": "code_required", "expires_in": CODE_TTL})
            while True:
                got = channel.receive(max(0, code.expires - time.monotonic()))
                if got is None:
                    return self._refuse(channel, ip, "Code expired")
                if got[0] != "json" or got[1].get("type") != "code":
                    return self._refuse(channel, ip, "Request cancelled")
                if code.check(got[1].get("code", "")):
                    break
                self.limiter.fail(ip)
                self.global_limiter.fail("all")
                if code.left <= 0 or time.monotonic() >= code.expires or self.limiter.blocked(ip):
                    return self._refuse(channel, ip, "Incorrect code. Request a new one")
                channel.send({"type": "bad_code", "attempts_left": code.left})
            channel.send({"type": "waiting_for_owner"})
            granted = self._wait(channel, lambda: self.ui.confirm(info), CONFIRM_TTL)
            if not granted:
                self.limiter.fail(ip)
                return self._refuse(channel, ip, "The owner did not approve the session")
            session = Session(self, channel, device_id, name, ip)
            session.permissions = set(granted) & set(core.PERMISSIONS)
            self.ui.close_prompt()
            self.session, self.pending = session, None
            self.set_device(device_id, name=name, ip=ip, last_session=time.strftime("%Y-%m-%d %H:%M"))
            channel.limit = core.MAX_CONTROL
            channel.send({"type": "approved", "token": session.token, "expires_in": SESSION_TTL,
                          "permissions": sorted(session.permissions), "os": platform.platform(),
                          "rdp": self.desktop.rdp_status()})
            approved = True
            self.audit.add("session_started", ip=ip, computer=name,
                           permissions=sorted(session.permissions))
            self.ui.session_started(session)
            threading.Thread(target=self._stream, args=(session,), daemon=True).start()
            reason = self._run(session)
        except ConnectionError as exc:
            reason = str(exc)
        finally:
            self.pending = None
            self.ui.close_prompt()
            if session:
                session.end(reason)
                if session.upload:
                    self._abort_upload(session)
                self.desktop.release()
                self.session = None
                self.ui.session_ended(session, reason)
                self.audit.add("session_ended", ip=ip, reason=reason)
            elif not approved:
                self.audit.add("pairing_closed", ip=ip)
            self.busy.release()

    def _stream(self, session):
        last, next_metrics = None, 0
        while session.alive:
            start = time.monotonic()
            try:
                if "monitor" in session.permissions and start >= next_metrics:
                    session.channel.send({"type": "metrics", **self.desktop.metrics()})
                    next_metrics = start + 2
                if "view" in session.permissions and not session.frame_pending:
                    frame = self.desktop.capture(session.quality)
                    digest = hashlib.sha1(frame).digest()
                    if digest != last and session.alive and "view" in session.permissions:
                        session.frame_pending, last = True, digest
                        session.channel.send(frame=frame)
            except ConnectionError:
                return
            except Exception as exc:
                self.audit.add("stream_error", error=str(exc)[:200])
                session.end("Screen capture or monitoring failed on the target")
                return
            time.sleep(max(0.01, 1 / session.fps - (time.monotonic() - start)))

    def _run(self, session):
        while session.alive:
            if time.monotonic() >= session.expires:
                return "Session expired. Pair again to continue"
            got = session.channel.receive(0.5)
            if not got:
                continue
            kind, msg = got
            if kind != "json" or not session.alive:
                return "Protocol error"
            token, seq = str(msg.get("token", "")), msg.get("seq")
            if not secrets.compare_digest(token.encode(), session.token.encode()):
                return "Invalid session token"
            if not isinstance(seq, int) or seq <= session.sequence:
                return "Replayed message rejected"
            session.sequence = seq
            action = msg.get("type")
            if action == "disconnect":
                return "Ended by the controller"
            self._handle(session, action, msg)
        return "Ended by the computer owner"

    def _reply(self, session, text):
        session.channel.send({"type": "notice", "text": text})

    def _abort_upload(self, session):
        handle, path, _, _ = session.upload
        session.upload = None
        handle.close()
        path.unlink(missing_ok=True)

    def _handle(self, session, action, msg):
        may = session.permissions.__contains__
        if action == "ack":
            session.frame_pending = False
        elif action == "settings":
            session.fps = min(30, max(1, int(msg.get("fps", 10))))
            session.quality = min(90, max(20, int(msg.get("quality", 60))))
        elif action == "mouse" and may("mouse"):
            self.desktop.mouse(msg)
        elif action == "key" and may("keyboard"):
            self.desktop.key(msg)
        elif action == "release":
            self.desktop.release()
        elif action == "power" and may("power") and msg.get("action") in POWER:
            what = msg["action"]
            self.desktop.release()
            if self.ui.ask("Power request", f"{session.name} wants to {what} this computer. Allow?") and session.alive:
                self.audit.add("power", action=what, computer=session.name)
                self.desktop.power(what)
                self._reply(session, f"{what} approved and started")
            else:
                self._reply(session, f"{what} was denied")
        elif action == "file_offer" and may("files"):
            name, size = safe_name(msg.get("name")), msg.get("size")
            if session.upload or not isinstance(size, int) or not 0 <= size <= MAX_FILE:
                return self._reply(session, "File refused: too large or a transfer is already running")
            self.desktop.release()
            if not (self.ui.ask("File transfer", f"Accept '{name}' ({size:,} bytes) from {session.name}?")
                    and session.alive):
                self.audit.add("file_denied", file=name)
                return self._reply(session, "The owner declined the file")
            self.inbox.mkdir(exist_ok=True)
            path, n = self.inbox / name, 1
            while path.exists():
                path, n = self.inbox / f"{Path(name).stem} {n}{Path(name).suffix}", n + 1
            session.upload = [open(path, "xb"), path, size, 0]
            session.channel.send({"type": "file_accepted"})
        elif action == "file_chunk" and may("files") and session.upload:
            data = base64.b64decode(msg.get("data", ""), validate=True)
            handle, path, size, done = session.upload
            if done + len(data) > size:
                return self._abort_upload(session)
            handle.write(data)
            session.upload[3] = done + len(data)
        elif action == "file_end" and may("files") and session.upload:
            handle, path, size, done = session.upload
            if done != size:
                self._abort_upload(session)
                return self._reply(session, "File transfer incomplete")
            handle.close()
            session.upload = None
            self.audit.add("file_received", file=path.name, size=size)
            self._reply(session, f"File saved on target as {path.name}")
