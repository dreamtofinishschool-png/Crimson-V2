import base64, queue, shutil, tempfile, threading, time, unittest
from pathlib import Path
import core, host, client, alerts, netutil


class UI:
    def __init__(self):
        self.codes, self.grant, self.allow, self.ended = queue.Queue(), {"view", "files", "mouse"}, True, queue.Queue()
    def show_code(self, info): self.codes.put(info["code"])
    def confirm(self, info): return self.grant
    def ask(self, *a): return self.allow
    def close_prompt(self): pass
    def session_started(self, s): pass
    def session_ended(self, s, reason): self.ended.put(reason)


class FakeDesktop:
    def __init__(self): self.log = []
    def capture(self, q): return b"jpeg-bytes"
    def mouse(self, m): self.log.append("mouse")
    def key(self, m): self.log.append("key")
    def release(self): pass
    def power(self, a): self.log.append(a)
    def metrics(self): return {}
    def rdp_status(self): return "test"


class Tests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        for n in ("a", "c"): (self.dir / n).mkdir()
        self.ui, self.desk = UI(), FakeDesktop()
        self.server = host.HostServer(self.ui, self.desk, self.dir / "a", port=0)
        self.server.inbox = self.dir / "inbox"
        self.server.start()

    def tearDown(self):
        self.server.stop()
        time.sleep(0.2)
        shutil.rmtree(self.dir, ignore_errors=True)

    def start(self):
        c = client.Client(self.dir / "c")
        c.connect("127.0.0.1", self.server.port)
        c.request()
        self.addCleanup(c.close)
        return c

    def until(self, c, kind):
        end = time.time() + 5
        while time.time() < end:
            got = c.receive(1)
            if got and got[0] == "json" and got[1]["type"] == kind: return got[1]
            if got and got[0] == kind: return got[1]
        self.fail("no " + kind)

    def pair(self):
        c = self.start()
        self.until(c, "code_required")
        c.send_code(self.ui.codes.get(timeout=3))
        return c, self.until(c, "approved")

    def test_code_single_use_and_expiry(self):
        now = [0]
        code = core.OneTimeCode(60, clock=lambda: now[0])
        plain = code.take_for_display()
        self.assertIsNone(code.plain)
        self.assertTrue(code.check(plain)); self.assertFalse(code.check(plain))
        late = core.OneTimeCode(60, clock=lambda: now[0]); plain = late.take_for_display()
        now[0] = 60
        self.assertFalse(late.check(plain))

    def test_approved_session_streams_and_enforces_permissions(self):
        c, ok = self.pair()
        self.assertEqual(ok["permissions"], ["files", "mouse", "view"])
        self.assertEqual(self.until(c, "frame"), b"jpeg-bytes")
        c.send("key", vk=65, down=True); c.send("power", action="shutdown")
        c.send("mouse", x=0, y=0, action="move"); time.sleep(0.5)
        self.assertEqual(self.desk.log, ["mouse"])

    def test_wrong_code_three_times_then_rate_limit(self):
        c = self.start(); self.until(c, "code_required")
        real = self.ui.codes.get(timeout=3)
        wrong = "000000" if real != "000000" else "111111"
        for _ in range(3): c.send_code(wrong)
        self.assertIn("Incorrect", self.until(c, "refused")["reason"])
        time.sleep(0.3)
        c = self.start(); self.until(c, "code_required")
        for _ in range(2): c.send_code("999999" if self.ui.codes.queue[0] != "999999" else "888888")
        self.until(c, "refused"); time.sleep(0.3)
        self.assertIn("Too many", self.until(self.start(), "refused")["reason"])

    def test_owner_denial(self):
        self.ui.grant = None
        c = self.start(); self.until(c, "code_required"); c.send_code(self.ui.codes.get(timeout=3))
        self.assertIn("did not approve", self.until(c, "refused")["reason"])

    def test_replay_ends_session(self):
        c, _ = self.pair()
        c.send("release"); c.sequence -= 1; c.send("release")
        self.assertIn("Replayed", self.ui.ended.get(timeout=3))

    def test_bad_token_ends_session(self):
        c, _ = self.pair()
        c.token = "forged"; c.send("release")
        self.assertIn("token", self.ui.ended.get(timeout=3))

    def test_revoke(self):
        c, _ = self.pair()
        self.server.revoke(c.identity.device_id)
        self.ui.ended.get(timeout=3); time.sleep(0.2)
        self.assertIn("revoked", self.until(self.start(), "refused")["reason"])

    def test_owner_disconnect(self):
        c, _ = self.pair()
        self.server.disconnect_all()
        self.assertTrue(self.ui.ended.get(timeout=3))

    def test_file_transfer_and_traversal(self):
        c, _ = self.pair()
        c.send("file_offer", name="..\\..\\evil.txt", size=5)
        self.until(c, "file_accepted")
        c.send("file_chunk", data=base64.b64encode(b"hello").decode()); c.send("file_end")
        self.until(c, "notice")
        self.assertEqual((self.dir / "inbox" / "evil.txt").read_bytes(), b"hello")

    def test_changed_identity_blocked(self):
        c, _ = self.pair(); c.close()
        core.save_json(self.dir / "c" / "pinned.json", {"127.0.0.1": "0" * 64})
        with self.assertRaises(ConnectionError): self.start()

    def test_no_code_in_logs(self):
        c, _ = self.pair()
        self.assertNotIn('"code"', (self.dir / "a" / "audit.jsonl").read_text())

    def test_alert_threshold_and_cooldown(self):
        now = [0]
        a = alerts.Alerts(cooldown=300, clock=lambda: now[0])
        high = {"cpu": 95, "ram": 10, "disk": 10}
        self.assertEqual(len(a.check("pc", high, alerts.DEFAULTS)), 1)
        self.assertEqual(a.check("pc", high, alerts.DEFAULTS), [])
        now[0] = 300
        self.assertEqual(len(a.check("pc", high, alerts.DEFAULTS)), 1)
        self.assertEqual(a.check("pc", high, {"enabled": False}), [])

    def test_broadcast_addresses(self):
        self.assertIn("255.255.255.255", netutil.broadcast_addresses())


if __name__ == "__main__":
    unittest.main()
