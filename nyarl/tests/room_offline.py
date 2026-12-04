"""Run real relay and three desktop clients with isolated profiles. No GUI required."""
import argparse
import hashlib
import json
import os
import queue
import re
import socket
import struct
import subprocess
import tempfile
import threading
import time
import zlib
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
        # 中继把房间拆成两份：state.json（元数据 + seen 环）与 journal-<gen>.log（Post/Ack/Drop 追加）。
        # 队列与等待位只存在于日志里，重放口径照 src/network/board/durable/server/state.rs 的 load：
        # state.json 给 gen 与名册，日志按序给队列，重放完摘掉空等待位、再按出生时刻剪到期。
        KIND_POST,KIND_ACK,KIND_COMMIT,KIND_DROP=1,2,5,6
        PAYLOAD_LEN={KIND_POST:57,KIND_ACK:33,KIND_COMMIT:8,KIND_DROP:32}
        HEADER_LEN=21
        # 与 server/catchup.rs 的 CONTROL_GRACE、server.rs 的 DEFAULT_RETENTION 一致。
        CONTROL_GRACE=3600
        def room_state():
            return json.loads((spool/"state.json").read_text("utf8"))
        def journal_path(meta):
            return spool/f"journal-{meta['gen']}.log"
        def retention():
            # <root>/quota.json 的 retention_hours；缺省与中继一致（24 小时）。
            try:
                hours=json.loads((dirs["relay"]/"board-relay"/"quota.json").read_text("utf8"))["retention_hours"]
                if isinstance(hours,int) and 1<=hours<=365*24:
                    return hours*3600
            except (OSError,ValueError,KeyError,TypeError):
                pass
            return 86400
        def records(raw):
            """扫一卷日志：[(记录起点, kind, payload)]。撞上第一条坏记录就停，同 journal::walk 的截断规则。"""
            assert len(raw)>=HEADER_LEN and raw[:4]==b"NYJ1" and raw[4]==1, "日志头不是 NYJ1 版本 1"
            out=[]
            at=HEADER_LEN
            while at+9<=len(raw):
                length,=struct.unpack_from("<I",raw,at)
                kind=raw[at+4]
                body=at+5+length
                if PAYLOAD_LEN.get(kind)!=length or body+4>len(raw):
                    break
                if zlib.crc32(raw[at:body])!=struct.unpack_from("<I",raw,body)[0]:
                    break
                out.append((at,kind,raw[at+5:body]))
                at=body+4
            return out
        def replay(meta):
            """state.json 的 gen 指向的那卷日志 → 队列。等待位按「members 减 departed」的字典序解释。"""
            order=sorted(set(meta["members"])-set(meta["departed"]))
            raw=(spool/f"journal-{meta['gen']}.log").read_bytes()
            base_seq,=struct.unpack_from("<Q",raw,5)
            epoch,=struct.unpack_from("<Q",raw,13)
            # state.json 是提交点：它指向的日志必须属于同一代次。
            assert (base_seq,epoch)==(meta["gen"],meta["epoch"]), "state.json 指向的日志头代次对不上"
            items=[]
            for _,kind,payload in records(raw):
                if kind==KIND_POST:
                    bits,=struct.unpack_from("<I",payload,53)
                    created,=struct.unpack_from("<Q",payload,41)
                    control=payload[40]!=0
                    items.append({"key":payload[:32].hex(),
                        "epoch":struct.unpack_from("<Q",payload,32)[0],
                        "control":control,
                        "created":created,
                        # 日志里不存 until：装载时按 created + 当前保留期现算，control 包多一小时宽限。
                        "until":created+(retention()+CONTROL_GRACE if control else retention()),
                        "bytes":struct.unpack_from("<I",payload,49)[0],
                        "waiting":{order[i] for i in range(len(order)) if bits>>i&1}})
                elif kind==KIND_ACK:
                    key,who=payload[:32].hex(),order[payload[32]]
                    for item in items:
                        if item["key"]==key:
                            item["waiting"].discard(who)
                elif kind==KIND_DROP:
                    key=payload[:32].hex()
                    items=[item for item in items if item["key"]!=key]
                # KIND_COMMIT：卷头的接续标记，对队列没有含义（load 里同样直接跳过）。
            return items
        def queue_items():
            for _ in range(50):
                meta=room_state()
                try:
                    items=replay(meta)
                except FileNotFoundError:
                    time.sleep(.02)  # 换卷窗口：state.json 已指向新卷、旧卷刚被删，重读一次
                    continue
                now=time.time()
                # 与 load 的收尾一致：等待位被确认干净的条目不再算在队列里，到期按出生时刻剪掉。
                return [{**item,"waiting":sorted(item["waiting"])}
                    for item in items if item["waiting"] and item["until"]>now]
            raise AssertionError("state.json 指向的日志一直读不到")
        def chats():
            # control 包是密钥侧的成员更新包：活到 created + 保留期 + CONTROL_GRACE，按 (成员, 代次)
            # 整组淘汰，不算聊天内容——与旧口径一样从这里过滤掉。
            return [x for x in queue_items() if not x["control"]]
        def age_post(key,created):
            """把某条投递的 Post 记录改写成更早的 created：payload 同长度改写，CRC 重算。"""
            path=journal_path(room_state())
            raw=bytearray(path.read_bytes())
            hits=[at for at,kind,payload in records(raw) if kind==KIND_POST and payload[:32].hex()==key]
            assert hits, f"日志里找不到 {key} 的 Post 记录"
            at=hits[-1]
            body=at+5+PAYLOAD_LEN[KIND_POST]
            struct.pack_into("<Q",raw,at+5+41,created)
            struct.pack_into("<I",raw,body,zlib.crc32(raw[at:body]))
            path.write_bytes(bytes(raw))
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
        assert {f.name for f in spool.iterdir()}=={"state.json",journal_path(room_state()).name,*(x.name for x in blobs)}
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
        pending=queue_items()
        assert len(pending)==1 and not pending[0]["control"]
        last=spool/pending[0]["key"]
        # 旧口径是直接改 state 里的 until；新布局不存 until，到期由 created + 保留期现算，所以把这条
        # Post 的 created 改到过去（同长度改写 + 重算 CRC）。control 包另有一小时宽限，上一行因此要求
        # 队列里剩下的这条是普通投递。
        age_post(pending[0]["key"],int(time.time())-retention()-60)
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
