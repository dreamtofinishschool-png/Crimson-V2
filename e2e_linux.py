"""Two real processes over TLS with real screen capture. Run: xvfb-run -a python3 e2e_linux.py"""
import base64, io, multiprocessing as mp, tempfile, time
from pathlib import Path
import client, host, winio


class AutoOwner:
    """Test stand-in for the person at the target PC."""
    def __init__(self, pipe): self.pipe = pipe
    def show_code(self, info): self.pipe.send(info["code"])
    def confirm(self, info): return {"view", "monitor", "files"}
    def ask(self, *a): return True
    def close_prompt(self): pass
    def session_started(self, s): pass
    def session_ended(self, s, reason): self.pipe.send(reason)


def agent(pipe, folder):
    server = host.HostServer(AutoOwner(pipe), winio.Desktop(), folder, port=0)
    server.inbox = Path(folder) / "inbox"
    server.start()
    pipe.send(server.port)
    pipe.recv()
    server.stop()


def main():
    from PIL import Image
    root = Path(tempfile.mkdtemp())
    (root / "a").mkdir(); (root / "c").mkdir()
    here, there = mp.Pipe()
    process = mp.get_context("spawn").Process(target=agent, args=(there, str(root / "a")))
    process.start()
    c = client.Client(root / "c")
    c.connect("127.0.0.1", here.recv()); c.request()
    seen, payload = {}, b"crimson" * 100000
    end = time.time() + 20
    while time.time() < end and not {"frame", "metrics", "saved"} <= seen.keys():
        got = c.receive(1)
        if not got:
            continue
        kind, value = got
        if kind == "frame":
            seen["frame"] = Image.open(io.BytesIO(value)).size
            c.send("ack")
        elif value["type"] == "code_required":
            c.send_code(here.recv())
        elif value["type"] == "approved":
            c.send("file_offer", name="big.bin", size=len(payload))
        elif value["type"] == "file_accepted":
            for i in range(0, len(payload), 256 * 1024):
                c.send("file_chunk", data=base64.b64encode(payload[i:i + 256 * 1024]).decode())
            c.send("file_end")
        elif value["type"] == "metrics":
            seen["metrics"] = value
        elif value["type"] == "notice":
            seen["saved"] = (root / "a" / "inbox" / "big.bin").read_bytes() == payload
    c.send("disconnect")
    assert here.poll(5) and "controller" in here.recv()
    here.send("stop"); process.join(10); c.close()
    print(seen)
    assert seen.get("frame") and seen.get("metrics") and seen.get("saved")
    print("END TO END OK")


if __name__ == "__main__":
    main()
