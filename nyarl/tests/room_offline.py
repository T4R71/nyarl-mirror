"""Run real relay and three desktop clients with isolated profiles. No GUI required."""
import argparse
import hashlib
import json
import os
import queue
import re
import socket
import subprocess
import tempfile
import threading
import time
from pathlib import Path

class Peer:
    def __init__(self, args, profile):
        env = dict(os.environ, NYARL_DATA_ROOT=str(profile))
        self.process = subprocess.Popen([str(x) for x in args], cwd=profile, env=env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            encoding="utf8", errors="replace", creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        self.lines = queue.Queue()
        def read():
            for line in self.process.stdout:
                self.lines.put(line.rstrip())
            self.lines.put(None)
        threading.Thread(target=read, daemon=True).start()

    def send(self, message):
        self.process.stdin.write(message+"\n")
        self.process.stdin.flush()

    def expect(self, pattern, timeout=60):
        end = time.monotonic()+timeout
        last = ""
        while True:
            try:
                line = self.lines.get(timeout=max(.01, end-time.monotonic()))
            except queue.Empty:
                line = None
            if line is None:
                raise AssertionError(f"waiting for {pattern}, last output: {last[:180]}")
            match = re.search(pattern, line)
            if match:
                return match
            if "邀请码 " not in line:
                last = line

    def close(self):
        self.send("/quit")
        assert self.process.wait(10) == 0

    def stop(self):
        if self.process.poll() is None:
            self.process.terminate()
            self.process.wait(10)

def eventually(check):
    deadline = time.monotonic()+15
    while not check():
        if time.monotonic()>deadline:
            raise AssertionError("relay queue did not reach expected state")
        time.sleep(.04)

def test(root, client, server, file_size):
    dirs = {name: root/name for name in ["relay","A","B","C"]}
    for folder in dirs.values():
        folder.mkdir()
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        address = f"127.0.0.1:{sock.getsockname()[1]}"
    jobs = []
    def run(args, name):
        peer = Peer(args,dirs[name])
        jobs.append(peer)
        return peer
    def relay():
        service = run([server,"--board",address],"relay")
        return service,service.expect(r"SHA-256 ([0-9a-f]{64})")[1]
    try:
        service,pin = relay()
        a = run([client,"group","create",address,pin],"A")
        room = a.expect(r"房间已打开 ([0-9a-f]{64})")[1]
        spool = dirs["relay"]/"board-relay"/"rooms-v6"/room
        def queue_items():
            return json.loads((spool/"state").read_text("utf8"))["queue"]
        def chats():
            return [x for x in queue_items() if not x["control"]]
        def join(name):
            a.send("/invite")
            code=a.expect(r"邀请码 ([A-Za-z0-9_-]+)$")[1]
            assert not code.startswith("room") and address not in code and pin not in code
            p = run([client,"group","join-code"],name)
            p.send(code)
            p.expect(room)
            a.expect(room)
            return p
        b=join("B")
        b.close()
        a.send("existing-members-only")
        a.expect("已提交投递")
        before_membership=chats()
        assert len(before_membership)==1 and len(before_membership[0]["waiting"])==1
        b_id=before_membership[0]["waiting"][0]
        c=join("C")
        assert chats()[0]["waiting"]==[b_id]
        b=run([client,"group","open",room],"B")
        b.expect("  existing-members-only$")
        b.expect(room)
        eventually(lambda:not queue_items())
        a.close()
        b.send("owner-offline")
        c.expect("  owner-offline$")
        eventually(lambda:len(chats())==1 and len(chats()[0]["waiting"])==1)
        c.close()
        a=run([client,"group","open",room],"A")
        a.expect("  owner-offline$")
        eventually(lambda:not queue_items())
        b.close()
        body=os.urandom(file_size)
        (dirs["A"]/"sample.bin").write_bytes(body)
        started=time.monotonic()
        a.send("offline-text-7851")
        a.expect("已提交投递")
        a.send("/file sample.bin")
        a.expect("已提交投递")
        submit_ms=(time.monotonic()-started)*1000
        a.close()
        pending=chats()
        assert len(pending)==2 and all(len(x["waiting"])==2 for x in pending)
        blobs=[spool/x["key"] for x in pending]
        assert {f.name for f in spool.iterdir()}=={"state",*(x.name for x in blobs)}
        for f in blobs:
            raw=f.read_bytes()
            assert b"offline-text-7851" not in raw and body[:32] not in raw and b"sample.bin" not in raw
        service.stop()
        orphan=spool/".room-write-interrupted"
        orphan.write_bytes(b"simulated incomplete ciphertext")
        service,new_pin=relay()
        assert not orphan.exists()
        assert pin==new_pin
        def receive(name):
            p=run([client,"group","open",room],name)
            p.expect("  offline-text-7851$")
            p.expect(f"文件 sample.bin · {file_size} 字节")
            p.send("/save returned.bin")
            p.expect("文件已保存")
            assert hashlib.sha256((dirs[name]/"returned.bin").read_bytes()).digest()==hashlib.sha256(body).digest()
            return p
        b=receive("B")
        eventually(lambda:len(chats())==2 and all(len(x["waiting"])==1 for x in chats()))
        assert all(f.exists() for f in blobs)
        b.close()
        b=run([client,"group","open",room],"B")
        b.expect(room)
        b.send("/members")
        b.expect("普通成员只能看到消息的发言人")
        c=receive("C")
        eventually(lambda:not chats() and not any(f.exists() for f in blobs))
        b.close()
        c.close()
        a=run([client,"group","open",room],"A")
        a.expect(room)
        a.send("expire-without-reading")
        a.expect("已提交投递")
        a.close()
        service.stop()
        state=json.loads((spool/"state").read_text("utf8"))
        assert len(state["queue"])==1
        last=spool/state["queue"][0]["key"]
        state["queue"][0]["until"]=int(time.time())-1
        (spool/"state").write_text(json.dumps(state),"utf8")
        service,_=relay()
        eventually(lambda:not chats() and not last.exists())
        a=run([client,"group","open",room],"A")
        a.expect(room)
        a.send("/kick "+b_id)
        a.expect(room)
        b=run([client,"group","open",room],"B")
        b.expect("已被移出")
        assert b.process.wait(10)!=0
        c=run([client,"group","open",room],"C")
        c.expect(room)
        eventually(lambda:not queue_items())
        a.send("remaining-device")
        c.expect("  remaining-device$")
        eventually(lambda:not chats())
        a.close()
        c.close()
        print(f"PASS: three profiles, join cutoff, removal, owner offline, restart, two independent ACKs, ciphertext unlink, expired unread message, exact file bytes. Text + {file_size:,}-byte file submission {submit_ms:.0f} ms.")
    finally:
        for job in reversed(jobs):
            job.stop()

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--client",type=Path,required=True)
    parser.add_argument("--relay",type=Path,required=True)
    parser.add_argument("--file-size",type=int,default=61337)
    args=parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="room-offline-") as work:
        test(Path(work),args.client.resolve(),args.relay.resolve(),args.file_size)
