# Vault Write-Up

本文保留逆向分析思路、关键算法还原与可复现求解脚本。

---

## 一、题目信息

- **题名**：Vault
- **类型**：Reverse
- **分值**：1000PT
- **附件**：`vault.exe`（Windows PE64）
- **目标**：分析离线许可证校验程序 `vault.exe`，还原能通过校验的序列号并获取程序输出的 `flag{...}`（花括号内为 32 位十六进制字符）。

---

## 二、静态结构与多阶段解码分析

### 2.1 PE64 基本信息

- 架构：`x86-64`（`PE32+`），`ImageBase = 0x140000000`，`EntryPoint RVA = 0x40a0`
- 节区：`.text`、`.rdata`、`.data`、`.pdata`、`.fptable`（无导出表、无资源节）
- 导入表：仅静态导入 `KERNEL32.dll`（103 个函数）
- TLS 目录：包含 1 个 TLS 回调函数 `0x140001010`

程序中的核心明文字符串位于 `.rdata`：

- `0x14001c420`: `"vault_no_such_module.dll"`
- `0x14001c440`: `"flag{%016llx%016llx}"`
- `0x14001c458`: `"serial: "`
- `0x14001c468`: `"Invalid serial."`

### 2.2 TLS 回调与种子 / 环境摘要派生

TLS 回调 `0x140001010` 在进程附加（`DLL_PROCESS_ATTACH`）时执行：

1. 调用 `0x140001060`，基于 `.rdata` 中 `0x14001c4b0` 处的字节码密文（长度 `0x3b58` 字节，由 `0x140020008` 给出）折叠计算全局种子 `S`（存放在 `0x14002cb48`）：
   $$S = 0\text{xde265dadcce037ba}$$
2. 在同一函数内依次将以下 5 个运行时特征值折入摘要 `g_tls_val`（存放在 `0x14002cb40`）：
   - `PEB->BeingDebugged`（正常环境为 `0`）
   - `PEB->NtGlobalFlag`（正常环境为 `0`）
   - `KUSER_SHARED_DATA.NtMajorVersion`（`0x7ffe026c`，Win10/11 为 `10`）
   - `SYSTEM_INFO.dwPageSize`（`0x1000`）
   - `SYSTEM_INFO.wProcessorArchitecture`（`AMD64` 为 `9`）

   在标准 Windows 10/11 x64 非调试环境下，折叠常量 `(0, 0, 10, 0x1000, 9)` 得到：
   $$\text{g\_tls\_val} = 0\text{x31f37572a6854d12}$$
3. 向当前线程 TLS 槽偏移 `+4` 写入校验标记 `0x5a17`。

### 2.3 64 位双射混淆函数 `mix(x)`

程序在 `0x1400018d0`（明文区）与 `0x140019fe0`（解码区）内实现了相同的 64 位可逆混淆函数 `mix(x)`，所有参数均由种子 `S` 派生：

```python
MASK64 = (1 << 64) - 1

def rol64(x, c):
    c &= 63
    return ((x << c) | (x >> (64 - c))) & MASK64

def mix(x, S):
    r8 = x & MASK64
    c1 = ((((S ^ 2) * 2) & MASK64) ^ (S & 0xff)) & 0x3f
    r8 ^= (r8 >> c1)
    m1 = (S ^ ((S << 5) & MASK64) ^ 0x8583dd7fdfc0b673) & MASK64
    r8 = (r8 * m1) & MASK64
    c2 = (S ^ ((S << 4) & MASK64) ^ 0xfffffff5) & 0x3f
    if c2:
        r8 = rol64(r8, c2)
    c3 = (S ^ ((S << 2) & MASK64) ^ 3) & 0x3f
    rdx = r8 ^ (r8 >> c3)
    m2 = (S ^ ((S << 6) & MASK64) ^ 0x7fe7cebf06c68303) & MASK64
    rdx = (rdx * m2) & MASK64
    c4 = (S ^ ((S << 3) & MASK64) ^ 0x1d) & 0x3f
    rdx ^= (rdx >> c4)
    return (rdx ^ S ^ ((S << 7) & MASK64) ^ 0x97dc2a34078a7127) & MASK64
```

### 2.4 受保护代码区自解码（`0x140001490`）

`main` 会先调用 `0x140001490` 对 `.text` 中 `0x140019540..0x14001ad20` 区间执行原地异或解码：

1. **非可写段完整性校验（`0x140001a70`）**：遍历所有 `Characteristics >= 0`（非可写）的 PE 节区，跳过待解码区间 `0x140019540..0x14001ad20` 和 IAT `0x14001c000..0x14001c340`，使用 `mix` 计算 128 位哈希：
   - `h0 = 0x5e829ce65ca5fe3e`
   - `h1 = 0x36e4c14acc657c37`
2. **运行时状态采集（`0x140001200`）**：
   - 调用 `0x140001a30` 触发除零异常并由 SEH 过滤函数 `0x14001ad30` 捕获异常码 `0xC0000094`，构造高/低 32 位均为该值的 64 位整数。
   - 创建挂起线程（入口 `0x140001000` -> `0x140001c90`），检查初始线程上下文寄存器并返回 `r12 * 0x83 + 0x1f`。
   - 调用 `CloseHandle(0)` 与 `LoadLibraryA("vault_no_such_module.dll")`，收集 `GetLastError()` 返回值 `6` 与 `126`。
   - 经 `mix` 混合后得到 `val_1200 = 0x7bbedde7a300a7c7`。
3. **密钥派生与解码**：
   - `r15 = mix(val_1200 ^ ror64(h1, 32) ^ h0) = 0x2267ab12d9994262`
   - 以 `keystream[i] = mix(r15 + i * step_mul)`（`step_mul = S ^ (S << 10) ^ 0xac091fb6b5abd80d`）逐 8 字节异或还原 `0x140019540..0x14001ad20`。
4. **自校验**：对解码后字节计算折叠哈希并与 `0x14001ad20` 返回的常量比对：
   - 计算值与期望值均为 `0xb064fee7ac73a077`，完全一致。

同时检查 `0x14002d5e0` 对应的 TLS 槽 `+4` 是否为 `0x5a17`，满足后将代码区恢复为 `PAGE_EXECUTE_READ`。

### 2.5 `main`（`0x1400016a0`）输入处理与 Flag 派生

1. 调用 `0x140001cf0` / `0x1400024b0` 初始化运行环境监测线程（通过动态解析的系统函数与句柄表检查调试器附加状态），同时调用 `0x140001490` 解码虚拟机函数。
2. 输出 `"serial: "` 并读取输入，过滤空白字符与连字符 `-`，将小写字母 `'a'..'z'` 转换为大写，要求规范化后的长度恰好为 `16` 字节。
3. 调用解码区入口 `0x14001a730` 执行虚拟机校验。
4. 校验通过后，将 16 字节序列号按小端序拆分为两个 64 位整数 `(w0, w1)`，直接计算并输出 Flag：
   ```python
   r9 = mix(S ^ (S << 0x18) ^ w0 ^ 0xf7fc03979331cb06)
   rax = mix(r9 ^ w1)
   flag_hi = S ^ (S << 0x19) ^ r9  ^ 0x23b6542c02a60529
   flag_lo = S ^ (S << 0x1a) ^ rax ^ 0x09b5225ce6cddbdc
   print(f"flag{{{flag_hi:016x}{flag_lo:016x}}}")
   ```

---

## 三、自定义虚拟机分析

### 3.1 字节码与查表结构

`.rdata` 中包含两段加密字节码：

- 主字节码：`0x14001c4b0`，长度 `0x3b58` 字节（1898 条 64 位指令 + 1 个尾部校验 qword）
- 备用字节码：`0x140020010`，长度 `0xff0` 字节（检测到调试/异常环境时走备用路径）

主字节码解码密钥为：

$$\text{bc\_key} = \text{mix}\big(S \oplus (S \ll 16) \oplus \text{g\_tls\_val} \oplus 0\text{x44f1ad5511b7ea33}\big)$$

逐 8 字节异或 `mix(bc_key + i * step_mul)` 解码后，前 1898 个 qword 的折叠校验值与末尾 qword `0x311530aae9ab2697` 完全一致。

虚拟机初始化（`0x140019540`）构建两张静态查表：

- **`T0`（256 字节）**：基于自定义 32 字符字母表（剔除了易混淆字符 `0, 1, I, O`）：
  ```text
  ABCDEFGHJKLMNPQRSTUVWXYZ23456789
  ```
  大写与对应小写字母均映射到索引 `0..31`，其余字节为 `0xff`。
- **`T1`（256 字节）**：初始为恒等置换 `[0, 1, ..., 255]`，以 `r10 = S ^ (S << 13) ^ 0xfda7207f20e05cae` 为种子，每步累加 `step_mul` 并取 `mix(r10) % (i + 1)` 执行 Fisher-Yates 洗牌得到的 256 字节双射置换表。

### 3.2 执行模型与指令编码

虚拟机维护 8 个 64 位通用寄存器 `R0..R7`、异常计数 `veh_cnt`、模式标志 `mode_flag`、指令步数 `step_cnt` 以及动态指令解密状态 `key_state`（初值为 `S ^ (S << 11) ^ 0x47ba357c512c67b0`）。

每一步取指：

```python
insn = code[pc] ^ mix(key_state + step_cnt * step_mul)
op_slot = insn & 0x1f
op = disp[op_slot]
ra = (insn >> 16) & 7
rb = (insn >> 24) & 7
imm = (insn >> 32) & 0xffffffff
```

其中 23 个有效操作语义（其余槽位映射至 `FAIL_HALT`）如下：

| 编号 | 助记符 | 语义 |
|---:|---|---|
| 0 | `MOV_LO` | `R[ra] = imm`（零扩展低 32 位） |
| 1 | `OR_HI` | `R[ra] |= imm << 32` |
| 2 | `LOAD_IN` | `R[ra] = serial[R[rb] & 0xff]` |
| 3 / 4 / 5 | `ADD` / `SUB` / `MUL` | 64 位模加 / 模减 / 模乘 |
| 6 / 7 / 8 | `XOR` / `AND` / `OR` | 64 位按位逻辑运算 |
| 9 / 10 | `SHL` / `SHR` | 64 位逻辑左移 / 右移（移位量 `& 63`） |
| 11 / 12 | `ROL` / `ROR` | 64 位循环左移 / 右移（移位量 `& 63`） |
| 13 | `MOV` | `R[ra] = R[rb]` |
| 14 | `ADD_OR_XOR` | `mode_flag == 1` 时为 `ADD`，否则为 `XOR` |
| 15 | `TBL` | `imm & 1` 时查 `T1`，否则查 `T0` |
| 16 | `VEH_TRAP` | 触发软件断点交由 VEH（`0x14001a570`）执行 `R[ra] = (R[ra] ^ mix(k_veh_base + (veh_cnt & 3))) * m_veh`，`veh_cnt += 1`，`mode_flag = veh_cnt & 1` |
| 17 | `MIX_STATE` | `key_state = mix(key_state ^ R[ra])` |
| 18 / 19 / 20 | `JEQ` / `JNE` / `JMP` | 跳转目标为 `mix(jmp_xor ^ imm) % num_insns` |
| 21 | `REMAP` | 动态重映射操作码槽 `disp[R[ra] & 31] = R[rb] & 31` |
| 22 | `CHECK_HALT` | 校验 `R6 == 0` 且 `(key_state >> 32) == imm`、`(key_state & 7) == ra`、`((key_state >> 3) & 7) == rb` |
| 23 | `FAIL_HALT` | `R6 |= 1` 并停机 |

### 3.3 控制流与终态校验

对比多组不同合法输入的虚拟机完整执行轨迹（共 1313 步）可以确认：

- **指令流与控制流完全与输入无关**：`REMAP`、`MIX_STATE` 与前序所有跳转均不依赖输入字节，`key_state` 的演化轨迹固定。
- 全部 16 个输入字节均按顺序执行 `LOAD_IN` -> `T0` -> `T1` 进入 128 位状态 `(R7, R3)`。
- 在 `pc = 1655..1665` 处比较最终状态与目标常量：
  - `R3 == 0xdf2dd4908790554a`
  - `R7 == 0x718cbbb2b968c74c`
  - `R6 = (R3 ^ 0xdf2dd4908790554a) | (R7 ^ 0x718cbbb2b968c74c)` 必须为 `0`
- 若 `R6 == 0`，则跳转到 `pc = 1683` 执行 `CHECK_HALT`，校验 `key_state == 0x3d81d23d888a14bb`（`exp_hi = 0x3d81d23d, exp_ra = 3, exp_rb = 7`），返回成功 `1`。

---

## 四、16 轮双射变换与精确逆推

### 4.1 单轮结构

每轮（`i = 0..15`）先将 128 位状态 `(R7, R3)` 整体左移 8 位，把映射后的输入字节 `b = T1[T0[serial[i]]]` 放入 `R3` 低 8 位：

```text
R7 = (R7 << 8) | (R3 >> 56)
R3 = (R3 << 8) | b
```

随后对该轮状态执行若干完全可逆的 64 位基本操作（且全部参数已知）：

- **常数异或 / 加 / 减**：直接逆运算（异或 / 减 / 加）
- **奇数乘法** `x = x * m (mod 2^64)`：乘以模逆 $m^{-1} \bmod 2^{64}$
- **循环移位** `ROL(x, k)` / `ROR(x, k)`：反向循环移位
- **自异或移位** `x ^= x >> k` / `x ^= x << k`（$k > 0$）：标准倍增法逆推
- **跨寄存器异或 / 移位异或** `R[dst] ^= R[src]`, `R[dst] ^= (R[src] >> k)`, `R[dst] ^= (R[src] << k)`：直接再次异或还原
- **低字节 S 盒替换** `x = (x & ~0xff) | T1[x & 0xff]`：使用 `T1_inv` 还原低 8 位
- **VEH 复合变换** `x = (x ^ kv) * m_veh`：先乘 `m_veh` 模逆再异或 `kv`

### 4.2 关键可逆性观察

理论上 `(R7, R3)` 左移 8 位会丢弃 `R7` 最高字节 `R7 >> 56`。但对比不同输入的追踪轨迹可以发现：**全部 16 轮中每轮在移位前被丢弃的 `R7 >> 56` 均为与输入完全无关的固定常量**（因为 `R7` 仅在后续轮次中逐步被输入字节覆盖并扩散到高位，在真正移出最高字节前均未受输入污染）。

因此无需任何爆破或 SMT 求解器：只要记录每轮的固定移出字节 `d[rnd]` 和操作序列 `ops[rnd]`，就可以从终态

$$(R7_{16}, R3_{16}) = (0\text{x718cbbb2b968c74c},\; 0\text{xdf2dd4908790554a})$$

按 `rnd = 15, 14, ..., 0` 逐轮精确逆推：

1. 逆序撤销 `ops[rnd]` 得到移位后的状态 `(R7_after, R3_after)`。
2. 直接读取该轮输入的置换值 `b = R3_after & 0xff`，查逆表 `idx = T1_inv[b]` 与 `alpha[idx]` 即得到第 `rnd` 位序列号字符。
3. 撤销 8 位移入还原上一轮终态：
   ```python
   r3_top = R7_after & 0xff
   R7 = ((d[rnd] << 56) | (R7_after >> 8)) & MASK64
   R3 = ((r3_top << 56) | (R3_after >> 8)) & MASK64
   ```

整个过程为纯 $O(1)$ 数学逆运算，毫秒级即可唯一还原全部 16 位序列号。

---

## 五、完整求解脚本

将以下脚本与题目附件 `vault.exe` 置于同一目录运行即可动态提取字节码并求解（不硬编码答案）：

```python
import struct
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
    data = Path("vault.exe").read_bytes()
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
```

---

## 六、验证与结果

将求解得到的 16 位序列号直接通过标准输入喂给原程序 `./vault.exe`（程序亦接受带连字符 `-`、空白或小写的等价形式）：

```text
> echo VJ4D6LRCUEAXX64B | ./vault.exe
serial: VJ4D6LRCUEAXX64B
flag{04ccfa2ba267828e1147c22474543ca1}
EXIT_CODE=0
```

- **有效序列号**：`VJ4D6LRCUEAXX64B`（规范化后 16 位）
- **Flag**：`flag{04ccfa2ba267828e1147c22474543ca1}`
