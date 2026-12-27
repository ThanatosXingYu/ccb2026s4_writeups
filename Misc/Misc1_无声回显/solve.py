#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
无声回显 - 完整解题脚本
用法:
    python solve.py incident_c2_v2.pcap sysmon_v2.jsonl
"""
import sys, re, json, struct, zlib, base64, hashlib, hmac, io, zipfile, statistics
import tempfile
from collections import defaultdict
from pathlib import Path

from scapy.all import rdpcap, IP, TCP, Raw, DNS, DNSQR, NTP
from PIL import Image

C2_DOMAIN = "edge-sync-services.net"
BOOTSTRAP_LABEL = b"incident-c2-bootstrap-v2"
SESSION_LABEL = b"incident-c2-session"


def reassemble(pk, src, dst, sport, dport):
    segs = []
    for p in pk:
        if p.haslayer(TCP) and p.haslayer(Raw) and p.haslayer(IP):
            if (p[IP].src == src and p[IP].dst == dst and
                    p[TCP].sport == sport and p[TCP].dport == dport):
                segs.append((p[TCP].seq, bytes(p[Raw].load)))
    if not segs:
        raise RuntimeError("stream not found")
    segs.sort()
    data = b""
    base = segs[0][0]
    for seq, payload in segs:
        off = seq - base
        if off > len(data):
            data += b"\x00" * (off - len(data))
        data = data[:off] + payload + data[off + len(payload):]
    return data


def xor_bytes(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def hmac_keystream(key, nonce, length):
    out = b""
    i = 0
    while len(out) < length:
        out += hmac.new(key, nonce + struct.pack(">I", i), hashlib.sha256).digest()
        i += 1
    return out[:length]


def parse_frame(raw):
    if raw[:4] != b"7KQZ":
        raise ValueError("bad magic")
    head = raw[:8]                    # magic(4)|version(1)|type(1)|seq(2)
    typ = raw[5]
    seq = struct.unpack(">H", raw[6:8])[0]
    nonce = raw[8:20]
    clen = struct.unpack(">H", raw[20:22])[0]
    ct = raw[22:22 + clen]
    tag = raw[22 + clen:]
    return head, typ, seq, nonce, ct, tag


def main(pcap_path, jsonl_path, work_dir):
    pk = rdpcap(str(pcap_path))
    rows = [json.loads(line) for line in open(jsonl_path, encoding="utf-8")]

    # ---------- 1. sysmon: 真实攻击链 ----------
    loader_ev = sorted(
        [r for r in rows if r.get("EventID") == 11
         and r.get("TargetFilename", "").endswith("EdgeUpdate_KB503.exe")],
        key=lambda r: r["UtcTime"])[0]
    host = loader_ev["Computer"]
    h_sha = loader_ev["Hashes"].split("=")[1]
    host_ip = sorted({r["SourceIp"] for r in rows if r.get("Computer") == host and "SourceIp" in r})[0]
    c2_ev = [r for r in rows if r.get("EventID") == 3 and
             r.get("Image", "").endswith("edgehost.fixture") and
             r.get("DestinationPort") == 8443][0]
    c2_ip = c2_ev["DestinationIp"]

    sync_q = [r["QueryName"] for r in rows
              if r.get("Computer") == host and r.get("EventID") == 22
              and ".sync." in r.get("QueryName", "")]
    sync_names = defaultdict(set)
    for query in sync_q:
        sm = re.match(r"^[^.]+\.([0-9a-f]+)\.(\d+)\.(\d+)\.", query)
        if sm:
            sync_names[int(sm.group(2))].add(query.lower())
    m = re.match(r"^([^.]+)\.([0-9a-f]+)\.(\d+)\.(\d+)\.", sync_q[0])
    implant_short, session_id = m.group(1), m.group(2)

    # seed_ok 注册表校验值
    seed_ok = None
    for r in rows:
        if r.get("EventID") == 13 and r.get("TargetObject", "").endswith("seed_ok"):
            seed_ok = int(r["Details"].split("=")[1], 16)
    print(f"[+] host={host} ip={host_ip} c2={c2_ip}:8443 seed_ok={seed_ok:#x}")
    print(f"[+] dns session={implant_short}.{session_id} fragments={len(sync_q)}")

    # ---------- 2. 从 pcap 提取 loader 下载，读配置 + 隐藏说明 ----------
    req = [p for p in pk if p.haslayer(TCP) and p.haslayer(Raw)
           and b"EdgeUpdate_KB503.exe" in bytes(p[Raw].load)
           and bytes(p[Raw].load).startswith(b"GET /releases/")]
    req = req[0]
    cli_ip, srv_ip = req[IP].src, req[IP].dst
    cli_port = req[TCP].sport
    buf = reassemble(pk, srv_ip, cli_ip, 80, cli_port)
    body = buf[buf.find(b"\r\n\r\n") + 4:]

    cfg_b64 = re.search(rb"CONFIG-BEGIN:([^:]+):CONFIG-END", body).group(1)
    config = json.loads(base64.b64decode(cfg_b64))
    campaign_id = config["campaign_id"]
    print(f"[+] config={config}")

    note = None
    for off in range(len(body) - 2):
        if body[off] == 0x78 and body[off + 1] in (0x01, 0x9C, 0xDA):
            try:
                out = zlib.decompressobj().decompress(body[off:])
                if b"key schedule" in out:
                    note = out.decode("utf-8", "replace")
                    break
            except zlib.error:
                pass
    print("[+] hidden key-schedule note recovered:")
    print(note)

    # ---------- 3. 还原 seed ----------
    # NTP: 本机异常 xmt，按时间旧→新，共 16 字节
    ntp_candidates = []
    for p in pk:
        if p.haslayer(NTP) and p[IP].src == host_ip:
            raw = bytes(p[NTP])
            if (raw[0] & 7) == 3:
                seconds = struct.unpack(">I", raw[40:44])[0]
                expected = int(float(p.time)) + 2208988800
                ntp_candidates.append((float(p.time), seconds - expected, raw[40:48]))
    median_delta = statistics.median(delta for _, delta, _ in ntp_candidates)
    ntp_xmt = sorted(
        (when, payload)
        for when, delta, payload in ntp_candidates
        if abs(delta - median_delta) > 3600
    )
    ntp16 = b"".join(x for _, x in ntp_xmt)[:16]

    # TTL: DNS 应答 TTL 低字节，按 seq 0..15
    ttls = defaultdict(list)
    for p in pk:
        if p.haslayer(DNS) and p[DNS].qr == 1 and p[DNS].an:
            an = p[DNS].an
            while an:
                try:
                    name = an.rrname.decode("latin1").lower().rstrip(".")
                    mm = re.match(r"^%s\.%s\.(\d+)\.\d+\." % (re.escape(implant_short), session_id), name)
                    if mm:
                        seq = int(mm.group(1))
                        if name in sync_names[seq]:
                            ttls[seq].append(an.ttl)
                except Exception:
                    pass
                an = an.payload
    ttl16 = bytes((ttls[i][0] & 0xFF) for i in range(16))

    h16 = bytes.fromhex(h_sha)[16:32]
    seed = bytes(a ^ b ^ c for a, b, c in zip(ntp16, ttl16, h16))
    check = hashlib.sha256(seed).digest()[:8].hex()
    assert check == f"{seed_ok:016x}", "seed check failed"
    print(f"[+] NTP16={ntp16.hex()}")
    print(f"[+] TTL16={ttl16.hex()}")
    print(f"[+] H[16:32]={h16.hex()}")
    print(f"[+] seed={seed.hex()}  sha256(seed)[:8]={check}  OK")

    # ---------- 4. 8443 真实会话 7 帧 ----------
    frames_by_port = defaultdict(list)
    for p in pk:
        if p.haslayer(TCP) and p.haslayer(Raw) and p.haslayer(IP):
            d = bytes(p[Raw].load)
            if d[:4] != b"7KQZ":
                continue
            if p[IP].src == host_ip and p[IP].dst == c2_ip and p[TCP].dport == 8443:
                frames_by_port[p[TCP].sport].append((p.time, d))
            elif p[IP].src == c2_ip and p[IP].dst == host_ip and p[TCP].sport == 8443:
                frames_by_port[p[TCP].dport].append((p.time, d))
    port = max(frames_by_port, key=lambda k: len(frames_by_port[k]))
    frames = [d for _, d in sorted(frames_by_port[port], key=lambda t: t[0])]
    print(f"[+] real 8443 session: client port {port}, frames={len(frames)}")

    # 爆破 n: 16000 <= n < 20000
    n_found = None
    for n in range(16000, 20000):
        bk = hashlib.pbkdf2_hmac("sha256", campaign_id.lower().encode(),
                                 BOOTSTRAP_LABEL + seed, n, 32)
        _, typ, seq, nonce, ct, tag = parse_frame(frames[0])
        head, _, _, _, _, _ = parse_frame(frames[0])
        prev = hashlib.sha256(b"").digest()
        fk = hmac.new(bk, head[4:8] + prev, hashlib.sha256).digest()
        pt = xor_bytes(ct, hmac_keystream(fk, nonce, len(ct)))
        if pt.startswith(b"{") and pt.endswith(b"}"):
            try:
                json.loads(pt)
                n_found = n
                break
            except Exception:
                pass
    assert n_found, "n not found"
    print(f"[+] n={n_found}")

    # 握手解密（type 1/2 用 bk）
    bk = hashlib.pbkdf2_hmac("sha256", campaign_id.lower().encode(),
                             BOOTSTRAP_LABEL + seed, n_found, 32)
    prev = hashlib.sha256(b"").digest()
    handshakes = {}
    for raw in frames:
        head, typ, seq, nonce, ct, tag = parse_frame(raw)
        if typ in (1, 2):
            fk = hmac.new(bk, head[4:8] + prev, hashlib.sha256).digest()
            pt = xor_bytes(ct, hmac_keystream(fk, nonce, len(ct)))
            handshakes[typ] = pt
        prev = hashlib.sha256(raw).digest()

    j1 = json.loads(handshakes[1])
    j2 = json.loads(handshakes[2])
    client_nonce = bytes.fromhex(j1["client_nonce"])
    server_nonce = bytes.fromhex(j2["server_nonce"])
    prk = hmac.new(bk, j1["implant_id"].encode() + client_nonce + server_nonce,
                   hashlib.sha256).digest()
    sk = hmac.new(prk, SESSION_LABEL + b"\x01", hashlib.sha256).digest()

    # 解密全部 7 帧
    plaintexts = []
    prev = hashlib.sha256(b"").digest()
    for raw in frames:
        head, typ, seq, nonce, ct, tag = parse_frame(raw)
        k = bk if typ in (1, 2) else sk
        fk = hmac.new(k, head[4:8] + prev, hashlib.sha256).digest()
        pt = xor_bytes(ct, hmac_keystream(fk, nonce, len(ct)))
        plaintexts.append((typ, pt.decode("utf-8", "replace")))
        prev = hashlib.sha256(raw).digest()
    print("[+] decrypted C2 frames:")
    for typ, pt in plaintexts:
        print(f"    type {typ}: {pt}")

    meta = None
    for _, pt in plaintexts:
        try:
            j = json.loads(pt)
        except Exception:
            continue
        if "bundle_password" in j:
            meta = j
            break
    bundle_pw = meta["bundle_password"]
    bundle_iter = int(meta["bundle_iter"])
    print(f"[+] bundle_password={bundle_pw} bundle_iter={bundle_iter}")

    # ---------- 5. DNS 分片重组 + BND2 解密 ----------
    frags = defaultdict(list)
    total_expected = None
    pat = re.compile(r"^%s\.%s\.(\d+)\.(\d+)\.([a-z2-7]+)\.([0-9a-f]{8})\.sync\." % (
        re.escape(implant_short), session_id))
    for p in pk:
        if p.haslayer(DNSQR) and p[DNS].qr == 0:
            try:
                name = p[DNSQR].qname.decode("latin1")
            except Exception:
                continue
            mm = pat.match(name)
            if not mm:
                continue
            seq, total, chunk, crc = int(mm.group(1)), int(mm.group(2)), mm.group(3), mm.group(4)
            ok = format(zlib.crc32(chunk.encode()) & 0xFFFFFFFF, "08x") == crc
            frags[seq].append((chunk, ok))
            total_expected = total
    chunks = []
    for seq in range(total_expected):
        candidates = frags.get(seq, [])
        good = [c for c, ok in candidates if ok]
        if not good:
            raise RuntimeError(f"missing valid fragment seq {seq}")
        chunks.append(good[0])
    big = "".join(chunks)
    container = base64.b32decode(big.upper() + "=" * ((-len(big)) % 8))
    assert container[:4] == b"BND2"
    salt = container[4:20]
    nonce = container[20:32]
    clen = struct.unpack(">I", container[32:36])[0]
    ct = container[36:36 + clen]
    tag = container[36 + clen:]

    material = hashlib.pbkdf2_hmac("sha256", bundle_pw.encode(), salt, bundle_iter, 64)
    assert hmac.new(material[32:], container[:36] + ct, hashlib.sha256).digest() == tag, "container HMAC failed"
    zip_bytes = xor_bytes(ct, hmac_keystream(material[:32], nonce, len(ct)))
    zf = zipfile.ZipFile(io.BytesIO(zip_bytes))
    print(f"[+] BND2 decrypted -> ZIP entries: {zf.namelist()}")
    out_dir = Path(work_dir) / "out"
    out_dir.mkdir(parents=True, exist_ok=True)
    zf.extractall(out_dir)
    print(f"[+] extracted to {out_dir}")

    # ---------- 6. 截图可见 FLAG-A + RGB LSB 的 FLAG-B ----------
    im = Image.open(out_dir / "screen_capture.png").convert("RGB")
    w, h = im.size
    px = im.load()
    bits = []
    for y in range(h):
        for x in range(w):
            r, g, b = px[x, y]
            bits += [r & 1, g & 1, b & 1]
    data = bytearray()
    for i in range(0, len(bits) - 7, 8):
        v = 0
        for j in range(8):
            v = (v << 1) | bits[i + j]  # 行优先 RGB, MSB-first
        data.append(v)
    assert data[:4] == b"LSB1"
    ln = struct.unpack(">H", data[4:6])[0]
    flag_b = data[6:6 + ln].decode()
    print(f"[+] LSB1 length={ln} payload={flag_b}")

    # FLAG-A 从截图中人工读取（终端画面: FLAG-A flag{EVIDENCE_CHA5N_）
    flag_a = "flag{EVIDENCE_CHA5N_"
    flag = flag_a + flag_b
    print(f"[+] FLAG = {flag}")
    return flag


if __name__ == "__main__":
    here = Path(__file__).resolve().parent
    work_root = here.parent.parent / ".ctf-work" / "tmp"
    work_root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="misc1-", dir=work_root) as temporary:
        if len(sys.argv) >= 3:
            pcap, js = sys.argv[1], sys.argv[2]
        else:
            attachment = here / "附件" / "无声回显.zip"
            with zipfile.ZipFile(attachment) as archive:
                archive.extractall(temporary)
            pcap = next(Path(temporary).rglob("incident_c2_v2.pcap"))
            js = next(Path(temporary).rglob("sysmon_v2.jsonl"))
        main(pcap, js, temporary)
