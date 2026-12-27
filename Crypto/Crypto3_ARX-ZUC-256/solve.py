#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ARX-ZUC-256 完整解题脚本。

依赖：sympy、z3-solver（Python 3.10 及以上）。
用法：
    python solve.py [data.json]
"""
import hashlib
import json
import sys
import zipfile
from pathlib import Path

from sympy import Matrix, QQ
from z3 import BitVec, BitVecVal, If, LShR, RotateLeft, Solver, ZeroExt, sat

MASK = 0xFFFFFFFF
D = [
    0x44D7, 0x26BC, 0x626B, 0x135E, 0x5789, 0x35E2, 0x7135, 0x09AF,
    0x4D78, 0x2F13, 0x6BC4, 0x1AF1, 0x5E26, 0x3C4D, 0x789A, 0x47AC,
    0x11C1, 0x2C92, 0x3679, 0x49D3, 0x5A9E, 0x6A9B, 0x7F84, 0x38B6,
    0x5D8A, 0x09F2, 0x4A3E, 0x7A15, 0x2D4E, 0x59B2, 0x8C01, 0x6E48,
]


def rotl(x, n):
    return ((x << n) | (x >> (32 - n))) & MASK


def F(s):
    a = (s[31] + s[29]) & MASK
    b = rotl(s[27], 7) ^ rotl(s[25], 11)
    c = (a + b) & MASK
    d = rotl(s[23], 13) ^ s[21]
    e = (c + d) & MASK
    f = rotl(s[19], 17) ^ s[17]
    g = (e + f) & MASK
    return g ^ rotl(s[15], 3)


def lfsr(s):
    v = s[0] ^ ((s[0] << 8) & MASK)
    for i in range(1, 32):
        if i % 4 == 1:
            v ^= s[i] >> 8
        elif i % 4 == 2:
            v ^= (s[i] << 16) & MASK
        elif i % 4 == 3:
            v ^= s[i] >> 16
        else:
            v ^= (s[i] << 8) & MASK
    v &= MASK
    if v == 0:
        v = MASK
    return v


def load_state(key, iv):
    return [((key[i] << 24) | (D[i] << 8) | iv[i]) & MASK for i in range(32)]


def arx_keystream(key, iv, init_rounds, out_rounds):
    s = load_state(key, iv)
    for _ in range(init_rounds):
        w = F(s)
        s = s[1:] + [lfsr(s) ^ w]
    out = []
    for _ in range(out_rounds):
        w = F(s)
        s = s[1:] + [lfsr(s) ^ w]
        out.append((w ^ s[0]) & MASK)
    return out


def expand_power_matrix(data):
    p = data["power_leak"]
    q, n, rows = p["q"], p["n"], p["m"]
    iv = bytes.fromhex(data["iv"])
    buf = hashlib.shake_256(b"ARX-ZUC-256/pwr_mat|" + iv).digest(rows * n * 2 + 48 * 4)
    A = [
        [int.from_bytes(buf[(i * n + j) * 2:(i * n + j) * 2 + 2], "little") % q for j in range(n)]
        for i in range(rows)
    ]
    keys = [
        int.from_bytes(buf[rows * n * 2 + 4 * i:rows * n * 2 + 4 * i + 4], "little")
        for i in range(48)
    ]
    return A, keys


def make_weights(keys):
    # 每种权重连续放 6 个，再用 SHAKE 展开的 48 个 uint32 做降序 Fisher-Yates。
    weights = [w for w in (1, 2, 4, 8, 16, 32, 64, 128) for _ in range(6)]
    for i in range(47, 0, -1):
        j = keys[i] % (i + 1)
        weights[i], weights[j] = weights[j], weights[i]
    return weights


def recover_u(data, A, keys, clean):
    p = data["power_leak"]
    q, n = p["q"], p["n"]
    weights = make_weights(keys)
    m = len(clean)
    A_norm, b_norm = [], []
    for t, row in enumerate(clean):
        inv = pow(weights[t], -1, q)
        A_norm.append([A[row][j] * inv % q for j in range(n)])
        b_norm.append(p["b"][row] * inv % q)

    # 规范化后 b' = A'u + eps，eps 只有 {-2,-1,1,2} 四种取值。
    # 格基最后一行放目标 b'，最后 1 列系数是 1；
    # 目标向量 (A'u - b', u, -1) = (-eps, u, -1) 的范数约 13。
    dim = m + n + 1
    basis = []
    for j in range(n):
        row = [0] * dim
        for i in range(m):
            row[i] = A_norm[i][j]
        row[m + j] = 1
        basis.append(row)
    for i in range(m):
        row = [0] * dim
        row[i] = q
        basis.append(row)
    row = [0] * dim
    for i in range(m):
        row[i] = b_norm[i]
    row[-1] = 1
    basis.append(row)

    reduced = Matrix(basis).lll(delta=QQ(99, 100))
    for r in range(dim):
        vec = [int(reduced[r, c]) for c in range(dim)]
        if abs(vec[-1]) != 1:
            continue
        sign = -vec[-1]
        raw = [sign * x for x in vec]
        u = raw[m:m + n]
        neg_eps = raw[:m]
        if not all(-2 <= x <= 2 for x in u):
            continue
        if not all(abs(x) in (1, 2) for x in neg_eps):
            continue
        ok = True
        for t, row_idx in enumerate(clean):
            lhs = sum(A[row_idx][j] * u[j] for j in range(n)) - weights[t] * neg_eps[t]
            if lhs % q != p["b"][row_idx] % q:
                ok = False
                break
        if ok:
            return u, weights, [-x for x in neg_eps]
    raise RuntimeError("LLL 没有找到满足侧信道方程的短向量")


def recover_partial_key(data, u):
    iv = bytes.fromhex(data["iv"])
    p = data["power_leak"]
    mask = hashlib.shake_256(
        b"ARX-ZUC-256/keyload|" + iv + bytes(v & 0xFF for v in u)
    ).digest(24)
    partial = bytes(a ^ b for a, b in zip(bytes.fromhex(p["key_partial_enc"]), mask))
    key = [None] * 32
    pos = 0
    for i in range(32):
        if i % 4 != 3:
            key[i] = partial[pos]
            pos += 1
    return key, partial


def solve_missing_bytes(data, key):
    xs = [BitVec(f"x{k}", 8) for k in range(8)]

    def Fz(s):
        a = s[31] + s[29]
        b = RotateLeft(s[27], 7) ^ RotateLeft(s[25], 11)
        c = a + b
        d = RotateLeft(s[23], 13) ^ s[21]
        e = c + d
        f = RotateLeft(s[19], 17) ^ s[17]
        g = e + f
        return g ^ RotateLeft(s[15], 3)

    def lfsrz(s):
        v = s[0] ^ (s[0] << 8)
        for i in range(1, 32):
            if i % 4 == 1:
                v ^= LShR(s[i], 8)
            elif i % 4 == 2:
                v ^= s[i] << 16
            elif i % 4 == 3:
                v ^= LShR(s[i], 16)
            else:
                v ^= s[i] << 8
        return If(v == BitVecVal(0, 32), BitVecVal(MASK, 32), v)

    def symbolic_state(iv):
        state = []
        for i in range(32):
            low = BitVecVal((D[i] << 8) | iv[i], 32)
            if i % 4 == 3:
                state.append((ZeroExt(24, xs[i // 4]) << 24) | low)
            else:
                state.append(BitVecVal((key[i] << 24) | (D[i] << 8) | iv[i], 32))
        return state

    solver = Solver()
    for trace in data["fault_traces"]:
        state = symbolic_state(bytes.fromhex(trace["iv"]))
        for _ in range(trace["fault_rounds"]):
            w = Fz(state)
            state = state[1:] + [lfsrz(state) ^ w]
        for word in trace["keystream"]:
            w = Fz(state)
            state = state[1:] + [lfsrz(state) ^ w]
            solver.add((w ^ state[0]) == BitVecVal(int(word, 16), 32))

    if solver.check() != sat:
        raise RuntimeError("SAT 模型无解")
    model = solver.model()
    missing = bytes(model.eval(x).as_long() for x in xs)
    for k, value in enumerate(missing):
        key[4 * k + 3] = value
    return key, missing


def main():
    here = Path(__file__).resolve().parent
    if len(sys.argv) > 1:
        data = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    else:
        attachment = here / "附件" / "ARX-ZUC-256.zip"
        with zipfile.ZipFile(attachment) as archive:
            data_name = next(
                name for name in archive.namelist() if name.endswith("data.json")
            )
            data = json.loads(archive.read(data_name).decode("utf-8"))
    p = data["power_leak"]
    telemetry = p["telemetry"]
    clean = [i for i, row in enumerate(telemetry) if max(row) - min(row) <= 4]
    dirty = [i for i, row in enumerate(telemetry) if max(row) - min(row) >= 25]
    print(f"[*] clean rows: {len(clean)}, dirty rows: {len(dirty)}")

    A, shuffle_keys = expand_power_matrix(data)
    u, weights, eps = recover_u(data, A, shuffle_keys, clean)
    print(f"[*] weights: {weights}")
    print(f"[*] u: {u}")

    key, partial = recover_partial_key(data, u)
    print(f"[*] known key bytes: {partial.hex()}")
    key, missing = solve_missing_bytes(data, key)
    print(f"[*] missing key bytes: {missing.hex()}")
    print(f"[*] full key: {bytes(key).hex()}")

    expected = [int(x, 16) for x in data["keystream"]]
    actual = arx_keystream(key, bytes.fromhex(data["iv"]), 16, 16)
    if actual != expected:
        raise RuntimeError("主密钥流校验失败")
    print("[*] main keystream check: OK")

    cipher = bytes.fromhex(data["flag_enc"])
    stream = hashlib.shake_256(bytes(key)).digest(len(cipher))
    flag = bytes(a ^ b for a, b in zip(cipher, stream))
    print(f"[+] flag: {flag.decode('utf-8', errors='replace')}")


if __name__ == "__main__":
    main()
