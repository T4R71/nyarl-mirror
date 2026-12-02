"""Exercise the installed test APK and desktop client over a reachable LAN relay."""
import argparse
import hashlib
import queue
import re
import subprocess
import tempfile
import threading
import time
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("serial")
parser.add_argument("address")
parser.add_argument("pin")
parser.add_argument("--client", type=Path, required=True)
parser.add_argument("--tablet-joins",action="store_true")
parser.add_argument("--parallel-install",action="store_true")
args = parser.parse_args()


class Peer:
    def __init__(self, cmd, directory):
        self.child = subprocess.Popen(cmd, cwd=directory, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                      stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace",
                                      creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        self.lines = queue.Queue()

        def pump():
            for line in self.child.stdout:
                self.lines.put(line.rstrip())
            self.lines.put(None)

        threading.Thread(target=pump, daemon=True).start()

    def wait(self, pattern, timeout=120):
        end = time.monotonic()+timeout
        while time.monotonic()<end:
            try:
                line = self.lines.get(timeout=max(0.1,end-time.monotonic()))
            except queue.Empty:
                break
            if line is None:
                break
            if line.startswith("INSTRUMENTATION_RESULT: result=FAIL"):
                raise RuntimeError(line[:300])
            match = re.search(pattern, line)
            if match:
                return match
        raise RuntimeError("Timed out or disconnected while awaiting " + pattern)

    def send(self, line):
        self.child.stdin.write(line+"\n")
        self.child.stdin.flush()


def payload(seed):
    return bytes((i*17+seed)%256 for i in range(61337))


def main():
    tablet = desktop = None
    with tempfile.TemporaryDirectory(prefix="room-interop-") as work:
        folder=Path(work)
        try:
            command=["adb","-s",args.serial,"shell","am","instrument","-w","-r"]
            runner=("org.nyarl.room.lan" if args.parallel_install else "org.nyarl.room")+".interop/org.nyarl.room.RoomInterop"
            client=str(args.client.resolve())
            if args.tablet_joins:
                desktop=Peer([client,"group","create",args.address,args.pin],folder)
                desktop.wait("本机群内设备")
                desktop.send("/invite")
                invite=desktop.wait(r"邀请码 ([A-Za-z0-9_-]+)")[1]
                tablet=Peer([*command,"-e","invite",invite,runner],folder)
            else:
                tablet=Peer([*command,"-e","address",args.address,"-e","pin",args.pin,runner],folder)
                invite=tablet.wait(r"INSTRUMENTATION_STATUS: invite=([A-Za-z0-9_-]+)")[1]
                desktop=Peer([client,"group","join-code"],folder)
                desktop.send(invite)
            desktop.wait("已进入聊天")
            desktop.send("desktop-check")
            # Desktop receipts and Android responses can interleave in either order.
            text=file=saved=False
            (folder/"desktop-pattern.bin").write_bytes(payload(29))
            desktop.send("/file desktop-pattern.bin")
            end=time.monotonic()+120
            while not (text and file and saved):
                line=desktop.wait(r"^(.*)$",max(0.1,end-time.monotonic()))[1]
                if re.search(r"^[0-9a-f]{12}\s+tablet-check$",line): text=True
                if re.search(r"^[0-9a-f]{12} 文件 tablet-pattern.bin · 61337 字节$",line):
                    file=True
                    desktop.send("/save returned.bin")
                if "文件已保存" in line: saved=True
            assert hashlib.sha256((folder/"returned.bin").read_bytes()).digest()==hashlib.sha256(payload(43)).digest()
            desktop.send("checks-complete")
            tablet.wait("INSTRUMENTATION_RESULT: result=PASS")
            desktop.send("/quit")
            assert desktop.child.wait(10)==0 and tablet.child.wait(10)==0
            print("PASS: Android and Windows exchanged text and 61,337-byte files in both directions; file bytes verified and an unconfirmed message replayed after reopening.")
        finally:
            for p in (desktop,tablet):
                if p and p.child.poll() is None:
                    p.child.terminate()
                    p.child.wait(10)

if __name__=="__main__":
    main()
