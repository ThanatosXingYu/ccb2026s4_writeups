import struct
import zipfile
from pathlib import Path

MASK64 = (1 << 64) - 1
ALPHA = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
TARGET_R3 = 0xdf2dd4908790554a
TARGET_R7 = 0x718cbbb2b968c74c


def parse_pe_sections(data: bytes):
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    nsec = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    opt_sz = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    sec_off = e_lfanew + 24 + opt_sz
    secs = []
    for i in range(nsec):
        vsz, va, rsz, rptr = struct.unpack_from("<8xIIII", data, sec_off + i * 40)
        secs.append((va, vsz, rptr, rsz))
    return secs


def rva2off(secs, rva: int) -> int:
    for va, vsz, rptr, rsz in secs:
        if va <= rva < va + max(vsz, rsz):
            off = rptr + (rva - va)
            if off < rptr + rsz:
                return off
    raise ValueError(f"RVA not mapped: {hex(rva)}")


def rol64(x: int, c: int) -> int:
    c &= 63
    return ((x << c) | (x >> (64 - c))) & MASK64


def ror64(x: int, c: int) -> int:
    c &= 63
    return ((x >> c) | (x << (64 - c))) & MASK64


def make_mix(S: int):
    c1 = ((((S ^ 2) * 2) & MASK64) ^ (S & 0xFF)) & 0x3F
    m1 = (S ^ ((S << 5) & MASK64) ^ 0x8583DD7FDFC0B673) & MASK64
    c2 = (S ^ ((S << 4) & MASK64) ^ 0xFFFFFFF5) & 0x3F
    c3 = (S ^ ((S << 2) & MASK64) ^ 3) & 0x3F
    m2 = (S ^ ((S << 6) & MASK64) ^ 0x7FE7CEBF06C68303) & MASK64
    c4 = (S ^ ((S << 3) & MASK64) ^ 0x1D) & 0x3F
    tail = (S ^ ((S << 7) & MASK64) ^ 0x97DC2A34078A7127) & MASK64

    def mix(x: int) -> int:
        r8 = x & MASK64
        r8 ^= r8 >> c1
        r8 = (r8 * m1) & MASK64
        if c2:
            r8 = rol64(r8, c2)
        rdx = r8 ^ (r8 >> c3)
        rdx = (rdx * m2) & MASK64
        rdx ^= rdx >> c4
        return (rdx ^ tail) & MASK64

    return mix


def inv_xorshr(y: int, k: int) -> int:
    k &= 63
    assert k > 0
    x = y & MASK64
    s = k
    while s < 64:
        x ^= x >> s
        s <<= 1
    return x & MASK64


def inv_xorshl(y: int, k: int) -> int:
    k &= 63
    assert k > 0
    x = y & MASK64
    s = k
    while s < 64:
        x ^= (x << s) & MASK64
        s <<= 1
    return x & MASK64


def inv_mul(y: int, m: int) -> int:
    return (y * pow(m, -1, 1 << 64)) & MASK64


def main():
    archive = Path(__file__).resolve().parent / "附件" / "Vault.zip"
    with zipfile.ZipFile(archive) as bundle:
        data = bundle.read("vault.exe")
    secs = parse_pe_sections(data)

    bc_len = struct.unpack_from("<I", data, rva2off(secs, 0x20008))[0]
    bc_off = rva2off(secs, 0x1C4B0)
    raw_q = list(struct.unpack_from(f"<{bc_len // 8}Q", data, bc_off))

    # 1. 计算种子 S
    S = bc_len
    for i, q in enumerate(raw_q):
        S = ((S ^ q) * (2 * i + 1)) & MASK64
    mix = make_mix(S)

    # 2. 折叠标准 Windows 10/11 x64 环境特征摘要
    acc = (S ^ ((S << 8) & MASK64) ^ 0x8D2743C13E4486BB) & MASK64
    mul = (S ^ ((S << 9) & MASK64) ^ 0x7171A56FD0D07993) & MASK64
    for v in (0, 0, 10, 0x1000, 9):
        acc = ((acc ^ v) * mul) & MASK64
    g_tls_val = acc

    # 3. 解码并校验虚拟机字节码
    step_mul = (S ^ ((S << 10) & MASK64) ^ 0xAC091FB6B5ABD80D) & MASK64
    bc_key = mix((S ^ ((S << 0x10) & MASK64) ^ g_tls_val ^ 0x44F1AD5511B7EA33) & MASK64)
    dec_q = [raw_q[i] ^ mix((bc_key + i * step_mul) & MASK64) for i in range(len(raw_q))]
    chk = (S ^ ((S << 8) & MASK64) ^ 0x8D2743C13E4486BB) & MASK64
    for q in dec_q[:-1]:
        chk = ((chk ^ q) * mul) & MASK64
    assert chk == dec_q[-1], "Bytecode checksum mismatch"
    code = dec_q[:-1]
    num_insns = len(code)

    # 4. 构造 T0 / T1 及其逆表
    T0 = [0xFF] * 256
    for idx, ch in enumerate(ALPHA):
        T0[ord(ch)] = idx
        if "A" <= ch <= "Z":
            T0[ord(ch.lower())] = idx

    T1 = list(range(256))
    r10 = (S ^ ((S << 0xD) & MASK64) ^ 0xFDA7207F20E05CAE) & MASK64
    for i in range(255, 0, -1):
        r10 = (r10 + step_mul) & MASK64
        j = mix(r10) % (i + 1)
        T1[i], T1[j] = T1[j], T1[i]
    T1_inv = [0] * 256
    for i, v in enumerate(T1):
        T1_inv[v] = i

    def trace_vm(serial_bytes: bytes):
        inp = bytearray(256)
        inp[: len(serial_bytes)] = serial_bytes
        R = [0] * 8
        veh_cnt = 0
        step_cnt = 0
        key_state = (S ^ ((S << 0xB) & MASK64) ^ 0x47BA357C512C67B0) & MASK64
        mode_flag = 0
        disp = list(range(23)) + [23] * 9
        pc = 0
        k_veh_base = (S ^ ((S << 0xE) & MASK64) ^ 0x2DA1F7580779A78B) & MASK64
        m_veh = (S ^ ((S << 0xF) & MASK64) ^ 0xFD698011A86CEC31) & MASK64
        jmp_xor = (S ^ ((S << 0xC) & MASK64) ^ 0xD1536B308F71ED36) & MASK64

        dropped = []
        cur_round = -1
        rounds_ops = [[] for _ in range(16)]
        pending_r0 = None

        while step_cnt < 5000 and pc < num_insns:
            insn = code[pc] ^ mix((key_state + step_cnt * step_mul) & MASK64)
            cur_pc = pc
            pc += 1
            step_cnt += 1
            op = disp[insn & 0x1F]
            ra = (insn >> 16) & 7
            rb = (insn >> 24) & 7
            imm = (insn >> 32) & 0xFFFFFFFF

            if cur_pc == 1655:
                break

            if op == 2:
                cur_round = R[rb] & 0xFF
                dropped.append(R[7] >> 56)
                pending_r0 = None
                R[ra] = inp[cur_round]
            elif op == 0:
                if ra == 0:
                    pending_r0 = None
                R[ra] = imm
            elif op == 1:
                R[ra] |= imm << 32
            elif op == 13:
                if cur_round >= 0 and ra == 0 and rb in (3, 7):
                    pending_r0 = (rb, None, 0)
                elif ra == 0:
                    pending_r0 = None
                if cur_round >= 0 and ra in (3, 7) and rb == 4:
                    rounds_ops[cur_round].append(("SBOX", ra))
                R[ra] = R[rb]
            elif op in (3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 14):
                real_op = (3 if mode_flag else 6) if op == 14 else op
                if cur_round >= 0:
                    if ra == 0 and pending_r0 and real_op in (9, 10):
                        pending_r0 = (pending_r0[0], "SHL" if real_op == 9 else "SHR", R[rb] & 63)
                    elif ra == 0:
                        pending_r0 = None
                    elif ra in (3, 7):
                        if real_op == 9 and (R[rb] & 63) == 8 and rb == 5:
                            pass
                        elif real_op == 8 and rb in (0, 1):
                            pass
                        elif real_op == 6 and rb == 0 and pending_r0 and pending_r0[1] is not None:
                            rounds_ops[cur_round].append(("XOR_SHIFT", ra, *pending_r0))
                            pending_r0 = None
                        elif real_op == 6 and rb in (3, 7):
                            rounds_ops[cur_round].append(("XOR_REG", ra, rb))
                        elif real_op == 6:
                            rounds_ops[cur_round].append(("XOR_C", ra, R[rb]))
                        elif real_op == 3:
                            rounds_ops[cur_round].append(("ADD_C", ra, R[rb]))
                        elif real_op == 4:
                            rounds_ops[cur_round].append(("SUB_C", ra, R[rb]))
                        elif real_op == 5:
                            rounds_ops[cur_round].append(("MUL_C", ra, R[rb]))
                        elif real_op == 11:
                            rounds_ops[cur_round].append(("ROL_C", ra, R[rb] & 63))
                        elif real_op == 12:
                            rounds_ops[cur_round].append(("ROR_C", ra, R[rb] & 63))

                if op == 3:
                    R[ra] = (R[ra] + R[rb]) & MASK64
                elif op == 4:
                    R[ra] = (R[ra] - R[rb]) & MASK64
                elif op == 5:
                    R[ra] = (R[ra] * R[rb]) & MASK64
                elif op == 6:
                    R[ra] ^= R[rb]
                elif op == 7:
                    R[ra] &= R[rb]
                elif op == 8:
                    R[ra] |= R[rb]
                elif op == 9:
                    R[ra] = (R[ra] << (R[rb] & 63)) & MASK64
                elif op == 10:
                    R[ra] >>= R[rb] & 63
                elif op == 11:
                    R[ra] = rol64(R[ra], R[rb] & 63)
                elif op == 12:
                    R[ra] = ror64(R[ra], R[rb] & 63)
                elif op == 14:
                    R[ra] = ((R[ra] + R[rb]) & MASK64) if mode_flag else (R[ra] ^ R[rb])
            elif op == 15:
                if ra == 0:
                    pending_r0 = None
                R[ra] = (T1 if (imm & 1) else T0)[R[rb] & 0xFF]
            elif op == 16:
                kv = mix((k_veh_base + (veh_cnt & 3)) & MASK64)
                if cur_round >= 0 and ra in (3, 7):
                    rounds_ops[cur_round].append(("VEH", ra, kv, m_veh))
                R[ra] = ((R[ra] ^ kv) * m_veh) & MASK64
                veh_cnt += 1
                mode_flag = veh_cnt & 1
            elif op == 17:
                key_state = mix(key_state ^ R[ra])
            elif op == 18:
                if R[ra] == R[rb]:
                    pc = mix(jmp_xor ^ imm) % num_insns
            elif op == 19:
                if R[ra] != R[rb]:
                    pc = mix(jmp_xor ^ imm) % num_insns
            elif op == 20:
                pc = mix(jmp_xor ^ imm) % num_insns
            elif op == 21:
                dst, src = R[ra] & 31, R[rb] & 31
                disp[dst] = src if src < 23 else 23
            elif op in (22, 23):
                break

        return dropped, rounds_ops, (R[3], R[7])

    # 5. 提取轮变换与固定移出字节，逆向求解 16 位序列号
    dropped, ops, _ = trace_vm(b"A" * 16)
    r3, r7 = TARGET_R3, TARGET_R7
    recovered = [""] * 16
    for rnd in range(15, -1, -1):
        st = {3: r3, 7: r7}
        for op in reversed(ops[rnd]):
            kind = op[0]
            if kind == "SBOX":
                v = st[op[1]]
                st[op[1]] = (v & ~0xFF) | T1_inv[v & 0xFF]
            elif kind == "XOR_C":
                st[op[1]] ^= op[2]
            elif kind == "ADD_C":
                st[op[1]] = (st[op[1]] - op[2]) & MASK64
            elif kind == "SUB_C":
                st[op[1]] = (st[op[1]] + op[2]) & MASK64
            elif kind == "MUL_C":
                st[op[1]] = inv_mul(st[op[1]], op[2])
            elif kind == "ROL_C":
                st[op[1]] = ror64(st[op[1]], op[2])
            elif kind == "ROR_C":
                st[op[1]] = rol64(st[op[1]], op[2])
            elif kind == "XOR_REG":
                st[op[1]] ^= st[op[2]]
            elif kind == "XOR_SHIFT":
                dst, src, shdir, amt = op[1], op[2], op[3], op[4]
                if dst == src:
                    st[dst] = inv_xorshr(st[dst], amt) if shdir == "SHR" else inv_xorshl(st[dst], amt)
                else:
                    st[dst] ^= (st[src] >> amt) if shdir == "SHR" else ((st[src] << amt) & MASK64)
            elif kind == "VEH":
                _, reg, kv, mv = op
                st[reg] = inv_mul(st[reg], mv) ^ kv
        r3, r7 = st[3], st[7]
        recovered[rnd] = ALPHA[T1_inv[r3 & 0xFF]]
        if rnd >= 1:
            r3_top = r7 & 0xFF
            r7 = ((dropped[rnd] << 56) | (r7 >> 8)) & MASK64
            r3 = ((r3_top << 56) | (r3 >> 8)) & MASK64

    serial = "".join(recovered)
    _, _, (chk_r3, chk_r7) = trace_vm(serial.encode())
    assert chk_r3 == TARGET_R3 and chk_r7 == TARGET_R7

    w0, w1 = struct.unpack("<QQ", serial.encode())
    r9 = mix((S ^ ((S << 0x18) & MASK64) ^ w0 ^ 0xF7FC03979331CB06) & MASK64)
    rax = mix(r9 ^ w1)
    flag_hi = (S ^ ((S << 0x19) & MASK64) ^ r9 ^ 0x23B6542C02A60529) & MASK64
    flag_lo = (S ^ ((S << 0x1A) & MASK64) ^ rax ^ 0x09B5225CE6CDDBDC) & MASK64
    print(f"serial: {serial}")
    print(f"flag{{{flag_hi:016x}{flag_lo:016x}}}")


if __name__ == "__main__":
    main()
