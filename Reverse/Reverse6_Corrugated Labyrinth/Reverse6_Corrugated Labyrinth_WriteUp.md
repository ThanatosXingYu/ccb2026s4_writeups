# Corrugated Labyrinth Writeup

## 0. 题目信息

| 项目 | 内容 |
| --- | --- |
| 题目 | Corrugated Labyrinth |
| 类型 | Reverse |
| 附件 | Linux ELF64 PIE，stripped |
| 输入长度 | 32 字节（也接受 33 字节且末尾为 `\n`） |
| 附件本地成功输出 | `flag{<输入的 32 字节>}` |
| 远端成功输出 | 固定 flag |
| 远端 | `ncat --ssl 脱敏.ccb.xctf.org.cn 9999` |



一个可通过校验的输入：

```text
7d10000000005eb60000000000000000
```

> 注意：附件中的 `challenge` 在本地校验通过后会把输入原样包进 `flag{...}` 输出；远端服务在校验通过后返回的是固定的真实 flag。上面这个输入可以触发远端成功分支，但远端返回的 flag 不是这个输入本身。

---

## 1. 程序行为与保护

### 1.1 输入

程序从 stdin 读取固定长度数据。经验证：

- 32 字节输入可以通过读取逻辑；
- 33 字节且最后一个字节为 `\n` 也可以；
- 校验失败统一输出 `Verify Failed`；
- 成功时本地附件输出 `flag{<输入>}`。

### 1.2 反调试与进程拆分

程序包含较明显的反调试/反模拟器逻辑，包括但不限于：

- 读取 `TracerPid`、`ptrace`；
- 检查 `cpuid`/运行环境；
- 时间/计时检查；
- `fork` + `pipe2` 的父子进程握手。

校验过程中：

- 子进程执行外层 VM 的 `0x00..0x1f` 条指令；
- 通过全局变量 `0x50bd0` 把外层滚动 hash 传给父进程；
- 父进程执行 `0x20..0x40` 条指令；
- 父进程在索引 `0x20` 处将内层 VM 计数器（`0x50bd8`）重置为 0。

在 GDB 中调试时，可以把两个反调试检查函数（偏移 `0x3cb40`、`0x3d0b0`）临时 patch 成直接返回 0，并用 `starti` 取得 PIE 基址后再定位 PIE 内的函数。

### 1.3 动态代码槽

程序会在 `0x3cfa0` 处初始化解密每个槽位的 32 字节 stub，放到 RWX 页中；`0x3ccc0` 负责校验并执行这些槽位代码。槽位按 `slot0 -> slot1 -> slot2 -> slot3 -> slot4 -> slot5` 的顺序串联，最终实现 S-box 生成、VM 程序生成和校验逻辑。

关键地址：

| 地址 | 作用 |
| --- | --- |
| `0x1b060` | `main` |
| `0x3cfa0` | 初始化解密/准备动态代码槽 |
| `0x3ccc0` | 校验并执行动态代码槽 |
| `0x3d2d0` | 外层 VM |
| `0x3d430` / `0x3d770` | 内层 VM 执行/生成相关代码 |
| `0x3ca00` | 最终 128 位比较 |
| `0x50120` | 8 个 `uint32_t` 的状态数组 |
| `0x50bd0` | 子进程回传外层滚动 hash |
| `0x50bd8` | 内层 VM 计数器 |

---

## 2. VM 结构

整体数据流可以概括为：

```text
32-byte input
      |
      v
state[8] = little-endian u32 x 8
      |
      v
outer VM (65 decoded instructions, 48 inner-VM calls)
      |
      v
h[i] = state[i] ^ state[i+4]   (i = 0..3)
      |
      v
compare with 0x8d98b6ed, 0x79f76a52, 0x28f0e22e, 0xf7056b9c
```

### 2.1 外层 VM

外层 VM 使用 16 位指令字：

- 4 位 opcode：`op = d & 0xf`
- 12 位 payload：`pay = d >> 4`
- 滚动 hash：`r11 = (r11 * 0x45d9f3b + op + pay) & 0xffff`
- 解码：`d = raw_word ^ r11`

外层共生成 65 条指令。通过对比不同首字节的解码结果可以发现：

- 前 63 条指令的解码结果固定，与 `input[0]` 无关；
- 只有最后两条来自 raw word `0x000e`、`0x000f` 的指令，因 `r11` 不同而依赖 `input[0]`；
- 前 63 条指令的 opcode 模式为 3 个 super-round：每轮 16 次 `0xb`，每 4 次插入 `0xc`，每 16 次插入 `0xd`。

外层 opcode 语义：

| opcode | 语义 |
| --- | --- |
| `0xb` | 调用内层 VM，payload 作为内层 payload |
| `0xc` | `state[i] ^= state[(i+1)&7] + (payload + 0x2c4a7d31)`，顺序 `i = 0..7` |
| `0xd` | `state[j] = rol32(state[j] ^ (state[(j+3)&7] + 0x4f3c1d92), (j+11)&31)`，顺序 `j = 0..7` |
| `0xe` | 最终比较检查，不修改 state |
| `0xf` | 停止外层 VM |
| 其他 | 不修改 state |

外层生成器核心代码：

```c
#define K 0x45d9f3bu

static int gen_outer(uint8_t first, uint16_t *out) {
    uint32_t seed = (0x7920u ^ first) & 0xffffu;
    uint32_t eax = seed;
    int n = 0;

    for (uint32_t edx = 0; edx < 0x30; edx++) {
        uint32_t ecx = (edx & 0xff) << 4;
        uint32_t r8d = ((ecx | 0xb) ^ eax);
        eax *= K;
        out[n++] = (uint16_t)r8d;

        r8d = edx + eax + 0xb;
        eax = r8d & 0xffffu;

        if (((~edx) & 3) == 0) {
            eax *= K;
            out[n++] = (uint16_t)((ecx | 0xc) ^ r8d);
            eax = (edx + eax + 0xc) & 0xffffu;
        }
        if (((~edx) & 0xf) == 0) {
            r8d = eax;
            eax *= K;
            out[n++] = (uint16_t)(r8d ^ 0xd);
            eax = (eax + 0xd) & 0xffffu;
        }
    }

    out[n++] = 0x000e;
    out[n++] = 0x000f;
    return n;  // 65
}
```

外层执行循环的等价伪代码：

```c
uint16_t words[65];
gen_outer(in[0], words);

uint32_t r11 = 0x7920u ^ in[0];
uint32_t counter = 0;

for (int idx = 0; idx < 65; idx++) {
    if (idx == 0x20) counter = 0;

    uint32_t d = words[idx] ^ r11;
    uint32_t op = d & 0xf;
    uint32_t pay = d >> 4;

    if (op == 0xb) {
        inner_vm(state, pay, counter);
        counter++;
    } else if (op == 0xc) {
        uint32_t c = pay + 0x2c4a7d31u;
        for (int i = 0; i < 8; i++) {
            uint32_t src = state[(i + 1) & 7];
            state[i] ^= src + c;
        }
    } else if (op == 0xd) {
        uint32_t c = 0x4f3c1d92u;
        for (int j = 0; j < 8; j++) {
            state[j] = rol32(state[j] ^ (state[(j + 3) & 7] + c), (j + 11) & 31);
        }
    } else if (op == 0xf) {
        break;
    }

    r11 = (r11 * K + op + pay) & 0xffffu;
}
```

### 2.2 内层 VM

内层 VM 的种子为：

```c
uint32_t seed = (state[payload & 7] ^ payload ^ 0x9e3779b9u) & 0xffffu;
```

内层程序固定生成 144 条 16 位指令，由 8 个块组成，每块 18 条。它同样使用滚动值解码：

- `op = d & 0x1f`（5 位）
- `pay = d >> 5`（7 位）
- 内层滚动 hash：`esi = (esi * 0x45d9f3b + idx + op + pay) & 0xffff`

内层 VM 是一个栈式虚拟机，栈深度上限为 32。其 opcode 语义如下：

| opcode | 语义 |
| --- | --- |
| 1 | 压入常量 `CONSTS[pay & 0xf]` |
| 2 | 压入 `state[pay & 7]` |
| 3 | 弹出并写入 `state[pay & 7]` |
| 4 | 加法 |
| 5 | 异或 |
| 6 | 反向减法：`pop b; stack[-1] = b - stack[-1]` |
| 7 | 乘法 |
| 8 | 循环左移 `pay & 31` |
| 9 | 右移 `pay & 31` |
| 10 | 按字节查 S-box：表号 `pay & 3` |
| 11 | 弹出栈顶 |
| 12 | 复制栈顶 |
| 13 | 交换栈顶两个元素 |
| 14 | 压入 `state[(counter + pay) & 7]` |
| 15 | 压入立即数 `pay` |

这里最容易被忽略的细节是 opcode 6 的方向。实际语义是“新栈顶 = 弹出的值 - 原栈顶”，即：

```c
uint32_t a = stack[--sp];
stack[sp - 1] = a - stack[sp - 1];
```

而不是通常直觉里的 `stack[sp-1] = stack[sp-1] - a`。这个细节会直接影响内层 VM 的结果。

内层生成器的关键代码：

```c
static int gen_inner(uint32_t payload, uint32_t seed, uint16_t *words) {
    uint32_t eax = seed & 0xffffu;
    int n = 0;
    uint32_t ebp = (payload - 7) & 0xffffffffu;

    for (uint32_t i = 0; i < 8; i++) {
        uint32_t r10 = i + 7;
        uint32_t ecx = (i & 0xff) << 5;
        uint32_t r15 = (i + 3) & 7;

        words[n++] = (uint16_t)((ecx | 2) ^ eax); eax *= K;
        uint32_t t = eax + i + 2;
        words[n++] = (uint16_t)((ecx | 1) ^ t); eax = t & 0xffffu;
        eax *= K; t = eax + i + 1;
        words[n++] = (uint16_t)(t ^ 4); eax = t & 0xffffu;
        eax *= K; t = eax + 4;
        words[n++] = (uint16_t)((((r10 & 0xff) << 5) | 8) ^ t); eax = t & 0xffffu;
        eax *= K; t = r10 + eax + 8;
        words[n++] = (uint16_t)(t ^ 0xc); eax = t & 0xffffu;
        eax *= K; t = eax + 0xc;
        words[n++] = (uint16_t)(t ^ 0x101); eax = t & 0xffffu;
        eax *= K; t = eax + 9;
        words[n++] = (uint16_t)(t ^ 0x1a9); eax = t & 0xffffu;
        eax *= K; t = eax + 0x16;
        words[n++] = (uint16_t)(t ^ 5); eax = t & 0xffffu;
        eax *= K; t = eax + 5;
        words[n++] = (uint16_t)(t ^ 0x121); eax = t & 0xffffu;
        eax *= K; t = eax + 0xa;
        words[n++] = (uint16_t)(t ^ 7); eax = t & 0xffffu;
        eax *= K; t = eax + 7;
        words[n++] = (uint16_t)(((r15 << 5) | 2) ^ t); eax = t & 0xffffu;
        eax *= K; t = eax + r15 + 2;
        words[n++] = (uint16_t)(t ^ 4); eax = t & 0xffffu;
        eax *= K; t = eax + 4;
        uint32_t r14 = (ebp + r10) & 3;
        words[n++] = (uint16_t)(((r14 << 5) | 0xa) ^ t); eax = t & 0xffffu;
        eax *= K; t = eax + r14 + 0xa;
        r14 = (i + 5) & 7;
        words[n++] = (uint16_t)(((r14 << 5) | 2) ^ t); eax = t & 0xffffu;
        eax *= K; t = eax + r14 + 2;
        words[n++] = (uint16_t)(t ^ 0x141); eax = t & 0xffffu;
        eax *= K; t = eax + 0xb;
        words[n++] = (uint16_t)(t ^ 0x69); eax = t & 0xffffu;
        eax *= K; t = eax + 0xc;
        words[n++] = (uint16_t)(t ^ 5); eax = t & 0xffffu;
        eax *= K; eax += 5;
        words[n++] = (uint16_t)((ecx | 3) ^ eax);
        eax = (eax & 0xffffu) * K;
        eax = (eax + i + 3) & 0xffffu;
    }
    return n;  // 144
}
```

### 2.3 最终比较

最终校验在 `0x3ca00`：

```c
h[0] = state[0] ^ state[4];
h[1] = state[1] ^ state[5];
h[2] = state[2] ^ state[6];
h[3] = state[3] ^ state[7];
```

比较目标为：

```text
h[0] == 0x8d98b6ed
h[1] == 0x79f76a52
h[2] == 0x28f0e22e
h[3] == 0xf7056b9c
```

按小端序排列的目标字节是：

```text
ed b6 98 8d 52 6a f7 79 2e e2 f0 28 9c 6b 05 f7
```

---

## 3. 还原检查器

### 3.1 Python 模型

先用 Python 实现完整变换，并与 GDB 运行结果对齐。对齐过程中修正了三个容易出错的地方：

1. 内层 opcode 6 是反向减法；
2. 外层到达索引 `0x20` 时，内层计数器重置为 0；
3. `state` 的初始数据直接来自输入的 32 个原始字节，不做额外重排。

在 `0*32`、`A*32`、`B*32`、`0123456789abcdef0123456789abcdef` 等输入上，Python 模型的最终 state 与 GDB 完全一致。

### 3.2 C 快速模型

Python 模型太慢，后续改用 C 实现。关键优化：

- 内层程序只取决于 `(payload, seed)`，其中 `seed` 是 16 位；前 63 条固定指令中包含 48 个 `0xb` 调用，payload 为 0x00..0x2f，末尾两条动态指令如果也解码成 `0xb`，可能出现更大的 payload，需要按需生成；
- 因此可以预计算 `48 × 65536 = 3,145,728` 个内层程序；
- 每个程序最多 144 条指令，预计算后只保留有效 op，压缩存储；
- 对固定输入，只需查表执行，速度足以进行批量搜索。

C 模型的主干如下：

```c
static void compute(uint8_t *in, uint32_t *h) {
    uint32_t state[8];
    for (int i = 0; i < 8; i++) {
        state[i] = (uint32_t)in[4*i]
                 | ((uint32_t)in[4*i+1] << 8)
                 | ((uint32_t)in[4*i+2] << 16)
                 | ((uint32_t)in[4*i+3] << 24);
    }

    uint16_t words[65];
    int nw = gen_outer(in[0], words);

    uint32_t r11 = 0x7920u ^ in[0];
    uint32_t counter = 0;

    for (int idx = 0; idx < nw; idx++) {
        if (idx == 0x20) counter = 0;

        uint32_t d = words[idx] ^ r11;
        uint32_t op = d & 0xf;
        uint32_t pay = d >> 4;

        if (op == 11) {
            inner_vm(state, pay, counter);
            counter++;
        } else if (op == 12) {
            uint32_t C = pay + 0x2c4a7d31u;
            for (int i = 0; i < 8; i++) {
                uint32_t src = state[(i + 1) & 7];
                state[i] ^= src + C;
            }
        } else if (op == 13) {
            uint32_t C = 0x4f3c1d92u;
            for (int j = 0; j < 8; j++) {
                state[j] = rol32(state[j] ^ (state[(j + 3) & 7] + C),
                                 (j + 11) & 31);
            }
        } else if (op == 15) {
            break;
        }

        r11 = (r11 * K + op + pay) & 0xffffu;
    }

    for (int i = 0; i < 4; i++) {
        h[i] = state[i] ^ state[i + 4];
    }
}
```

---

## 4. 关键观察：校验器是 lossy 的

内层 VM 会覆盖 `state` 的部分 dword，而且程序本身依赖 `state` 的低 16 位生成。因此对于一条具体路径，最终 hash 往往只依赖一部分输入 dword，其余 dword 会被覆盖掉，成为 decoy。

对我们找到的输入：

```text
7d10000000005eb60000000000000000
```

其依赖掩码为 `0xD`，即只有输入 dword 0、2、3 会影响最终 hash；dword 1、4、5、6、7 是无关的。

例如下面两个输入都能得到同一个目标值：

```text
7d10000000005eb60000000000000000
7d10abcd00005eb6abcdabcdabcdabcd
```

而只改 dword 2 则结果会变化：

```text
7d100000abcd5eb60000000000000000
-> 5cedf09b 153f4f92 8677c765 ce71883a
```

这说明：

1. 校验器不是单射，存在多个可通过的 32 字节输入；
2. 仅凭附件二进制，无法从最终 hash 唯一恢复作者输入的 decoy 部分；
3. 但只要能找到一个通过输入，就能让远端成功分支返回真正的 flag。

这也解释了为什么直接猜主题短语、hash 或做普通单 dword 搜索很难命中；必须利用具体路径的可忽略 dword 结构来缩小搜索空间。

---

## 5. 求解过程

### 5.1 目标

最终比较等价于寻找 32 字节输入，使：

```text
H(input) = (0x8d98b6ed, 0x79f76a52, 0x28f0e22e, 0xf7056b9c)
```

直接做 2^128 的搜索不可能。利用上面“只有部分 dword 有效”的性质，可以把搜索限制到一个 2^32 的切片。

### 5.2 固定 decoy，搜索两个十六进制 dword

考虑 32 字节输入全部为小写十六进制字符。每个 dword 对应 4 个十六进制字符，因此一个 dword 有 16^4 = 65536 种取值。

根据路径分析，把 dword 2 固定为 ASCII 的 `0000`，把 dword 1、4、5、6、7 也固定为 `0000`，只枚举 dword 0 和 dword 3：

```python
for v1 in range(0x10000):
    for v2 in range(0x10000):
        inp = f"{v1:04x}00000000{v2:04x}" + "0" * 16
        if H(inp) == target:
            print(inp)
```

这只需要 2^32 次检查。

### 5.3 OpenCL/GPU 加速

用 OpenCL 实现同一检查器，在 NVIDIA GPU 上并行枚举 32 位候选空间。实测速度约为每秒 1500 万次检查量级。

搜索 `dword0, dword3` 这一组时很快命中：

```text
v1 = 0x7d10
v2 = 0x5eb6
```

对应输入：

```text
7d10000000005eb60000000000000000
```

这里把 dword2 固定为 `0000` 是针对目标路径的切片选择；该切片中存在有效原像，因此不需要再遍历 dword2 的全部 65536 种取值。对其他输入路径，有效的 dword 集合可能会变化。

程序内的最终 hash 正好为：

```text
8d98b6ed 79f76a52 28f0e22e f7056b9c
```

### 5.4 验证

本地附件二进制对该输入输出：

```text
flag{7d10000000005eb60000000000000000}
```

向远端发送该输入：

```bash
printf '7d10000000005eb60000000000000000\n' \
  | ncat --ssl 脱敏.ccb.xctf.org.cn 9999
```

返回：

```text
flag{2H6tZwD6r5yt4VUSkJdnoLwscWY8EaTI}
```

再测试一个同样通过校验的变体：

```bash
printf '7d10abcd00005eb6abcdabcdabcdabcd\n' \
  | ncat --ssl 脱敏.ccb.xctf.org.cn 9999
```

仍然返回同一个：

```text
flag{2H6tZwD6r5yt4VUSkJdnoLwscWY8EaTI}
```

而把 flag 内容本身当输入：

```bash
printf '2H6tZwD6r5yt4VUSkJdnoLwscWY8EaTI\n' \
  | ncat --ssl 脱敏.ccb.xctf.org.cn 9999
```

返回：

```text
Verify Failed
```

因此可以确认：

- `7d10000000005eb60000000000000000` 是校验器接受的原像；
- 远端返回的 `2H6tZwD6r5yt4VUSkJdnoLwscWY8EaTI` 是题目真正的固定 flag，不是需要作为输入提交的密码；
- 输入不唯一，但远端的成功分支会返回同一个 flag。

## 

---

## 附录：配套脚本

仓库中的完整求解脚本为 `solve.py`，可直接读取本地附件并输出最终 flag。

本次分析使用的文件均放在 `corrugated_work/` 下：

| 文件 | 说明 |
| --- | --- |
| `simF.py` | 完整 Python 行为模型 |
| `fcheck.c` | 快速 C 模型、批量扫描和暴力搜索 |
| `sbox_data.h` | 从运行时 dump 的 4×256 S-box 表 |
| `kernel.cl` / `kernel2.cl` | OpenCL GPU 检查器与搜索内核 |
| `gpu_k2.py` | GPU 上按两个十六进制 dword 枚举的脚本 |
| `found_input.txt` | 最终通过校验的输入 |
