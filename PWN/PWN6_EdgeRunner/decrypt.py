import struct

RAW = open("edgerunner_runtime", "rb").read()

def at(va, n):
    # 静态 ELF: .rodata 的 VMA 0x60c000 对应文件偏移 0x20c000
    return RAW[va - 0x400000: va - 0x400000 + n]

S = at(0x60c720, 256)                        # 256-byte S-box
U = struct.unpack("<31I", at(0x60c6a4, 124))  # 轮密钥生成常量
M = 0xffffffff

def rol32(x, n): return ((x << n) | (x >> (32 - n))) & M
def ror32(x, n): return ((x >> n) | (x << (32 - n))) & M

def sbox32(v):
    return (S[v & 255] | (S[(v >> 8) & 255] << 8) |
            (S[(v >> 16) & 255] << 16) | (S[(v >> 24) & 255] << 24))

# sub_4036b0 生成 32 轮密钥（正常加密顺序）
def make_keys():
    v2, v3 = 0xfa81c441, 0x2a1a0e7e
    v4, v5, v6 = 0x95a3bd4f, 0xaa9af587, 0x6a5a46b6
    keys = []
    for i in range(32):
        s = sbox32(v5 ^ v6 ^ v4 ^ v2)
        v9 = v3 ^ ror32(s, 15) ^ rol32(s, 7) ^ s
        keys.append(v9)
        if i == 31:
            break
        v2 = U[i]
        v3 = v6
        v6 = v5
        v5 = v4
        v4 = v9
    return keys

KEYS = make_keys()
IV = b"not a TypedArray"

def F(b, c, d, k):
    s = sbox32(b ^ c ^ d ^ k)
    return (s ^ ror32(s, 15) ^ rol32(s, 3) ^ rol32(s, 9) ^ ror32(s, 9)) & M

def decrypt_block(blk):
    w = list(struct.unpack(">4I", blk))[::-1]   # 撤销输出 word 反序
    for i in range(31, -1, -1):
        A, B, C, D = w
        w = [D ^ F(A, B, C, KEYS[i]), A, B, C]
    return struct.pack(">4I", *w)

# 从 0x758888 读出的 48 字节密文
CT = bytes.fromhex(
    "866f8e3abbc5f34f65cb36ff5ef7edab"
    "5cdffab9b79a9d7f0da002bcaae5bef2"
    "dce745c99bc1b283fd4e004c0b7b841f"
)

out = b""
prev = IV
for i in range(0, len(CT), 16):
    block = CT[i:i + 16]
    out += bytes(a ^ b for a, b in zip(decrypt_block(block), prev))
    prev = block

pad = out[-1]
print(out[:-pad].decode())
