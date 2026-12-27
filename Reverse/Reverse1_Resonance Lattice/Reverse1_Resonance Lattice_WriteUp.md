# Resonance Lattice WriteUp

## 摘要

附件中的 `challenge` 是静态链接的 x86-64 ELF，读取 128 位十六进制字符串并按 8 个 8 字节 epoch 串联校验。每个 epoch 使用一条探针记录和一条主校验记录，记录由自定义 ChaCha 变体解密，密钥链绑定代码段摘要、前序输入、前序回执和当前探针回执。主校验分别使用 RegVM、StackVM 和 RV32IM，约束涵盖 SPN、Feistel、LWE、64 位双射、模素数幂同余、HNP、LPN 和双目标背包。

本地附件最终载荷：

```text
7d42126ff8d8291b939426ae4a818a2b5138717b000f5439fb9ae2acbc0000007cfb0a000169b90078b7236beb2305c583d09bb46ea6b7817736efffb2f07a40
```

本地全链路验证输出为：

```text
flag{LOCAL_TEST_OK}
```

该题的实际 flag 由远端容器的 `/flag` 提供；`verify.py` 使用临时测试标记验证本地载荷，能够完整通过记录认证、8 个 epoch 和最终聚合校验。

## 文件与记录表

关键信息如下：

| 项目 | 值 |
| --- | --- |
| ELF SHA256 | `bec88173babfebe18466bf9ad150fe49eb76dceda9bc75d94b27b9e9c600d840` |
| `.text` SHA256 | `c9e3e76dddc5acfe421cf007a08ddbe47b218dc10471bbbe0c8a964afbee850f` |
| 记录表地址 | `0x48b2a0` |
| 记录表正文长度 | `30109` 字节 |
| 正文 SHA256 前 8 字节 | `7b6859241e36716e` |

记录表正文包含 16 条记录，每条格式为：

```text
salt[16] || nonce[12] || ciphertext_len_le32 || tag[16] || ciphertext
```

长度序列为：

```text
[160, 829, 113, 1055, 216, 6856, 113, 525,
 216, 578, 160, 1032, 113, 16084, 216, 1075]
```

每个 epoch 使用 `rec[2i]` 作为探针记录、`rec[2i+1]` 作为主校验记录。

## 密钥链与记录解密

代码段摘要 `text_hash` 是记录密钥的根。定义：

```text
aux(0)     = rec[1].salt || 0^16
aux(i)     = feedback(i-1)
keyA(i)    = SHA256(text_hash || aux(i) || rec[2i].salt)
keyB(0)    = SHA256(text_hash || rec[1].salt)
keyB(i)    = SHA256(text_hash || input[0:8i] || aux(i)
                    || replyA(i) || rec[2i+1].salt)
feedback(i)= SHA256("R5" || byte(i) || replyB(i))
```

记录标签为 `HMAC-SHA256(key, ciphertext)[:16]`。记录流密码是 ChaCha 变体：

- 状态字为 `[c0, c1, c2, c3, key0..7, ctr, nonce0..2]`；
- `c0 = 0x243f6a88 ^ ((mode + 1) * 0x9e3779b9)`；
- `mode = epoch & 3`；
- 双轮次数为 `[6, 8, 10, 12]`；
- 旋转常量依次为 `(16,12,8,7)`、`(15,11,9,5)`、`(13,17,7,11)`、`(11,19,5,13)`；
- 每块结束后将 16 个状态字与初始状态相加，按小端 32 位字输出密钥流。

先验证记录标签，再用密钥流异或密文，即可得到当前 epoch 的 VM 程序。

## 三类虚拟机

| Worker | 虚拟机 | 主要特征 |
| --- | --- | --- |
| 0、3 | RegVM | 16 个 64 位寄存器，MSB 优先位流，5 位操作码经 SplitMix64 解扰，数据位于 `0x400` |
| 1、4 | StackVM | 64 位栈机，块级 Fisher-Yates 操作码置换，数据位于 `0x400` |
| 2 | RV32IM | 标准 RISC-V RV32IM，输入位于 `0x80000000`，数据位于 `0x80000100` |

路由表为：

```text
probeA = [2, 3, 4, 0, 1, 2, 3, 4]
probeB = [0, 1, 2, 3, 4, 2, 0, 1]
```

父进程与 worker 使用 48 字节帧通信。第一帧携带操作码、epoch、记录长度、分块数和 32 字节辅助数据；后续帧每块携带最多 32 字节程序数据。worker 的 32 字节输出直接参与 `feedback` 与下一 epoch 的密钥派生。

## 逐 epoch 求解

| Epoch | 主校验 | 数学模型 | 本地输入 |
| --- | --- | --- | --- |
| 0 | RegVM | 两轮 GF(2^8) SPN | `7d42126ff8d8291b` |
| 1 | StackVM | 12 轮 Feistel，L12 为自由 32 位量 | `939426ae4a818a2b` |
| 2 | RV32IM | 48×32 模 2897 LWE | `5138717b000f5439` |
| 3 | RegVM | 28 个整除条件与 64 位双射 | `fb9ae2acbc000000` |
| 4 | StackVM | 模 251^3 的四次同余与低字节约束 | `7cfb0a000169b900` |
| 5 | RV32IM | 模 2^127-1 的 80 位 HNP | `78b7236beb2305c5` |
| 6 | RegVM | 1024 行含噪 GF(2) 线性方程组 | `83d09bb46ea6b781` |
| 7 | StackVM | 双目标基 4 背包 | `7736efffb2f07a40` |

### Epoch 0

主程序为 RegVM。数据区包含 256 字节 S-box、两轮密钥常量、两个 8×8 GF(2^8) 矩阵以及目标值。正向关系为：

```text
y1 = C2 * S(x ^ C1) ^ C3
y2 = C5 * S(y1 ^ C4) ^ C6
y2 = C7
```

在 GF(2^8) 上求两个矩阵的逆，再逆序应用逆 S-box，得到：

```text
x0 = 7d42126ff8d8291b
feedback0 = 68846269b6435893a1d03ae0fbf6c6d6c472eeaf6a291c144b87b40dc5739354
```

### Epoch 1

主程序为 StackVM。12 轮 Feistel 的轮函数为：

```text
f(R, K) = ROL32(S4(R ^ K), 7) ^ (R >> 13) ^ K
(L', R') = (R, L ^ f(R, K))
```

目标 `R12 = 0x1fbbb886`。从固定的 `(L12, R12)` 逆推 12 轮可得到 `(L0, R0)`。`L12` 是自由 32 位量，需要结合下一 epoch 的 `keyA(2)` 验证记录头后确定：

```text
L12 = 822074491
x1 = 939426ae4a818a2b
feedback1 = 1ae163af090aaa1db9eb1138b508bcafc8b04c1e55edd145da2135bfe3fc8d19
```

### Epoch 2

主程序为 RV32IM。输入块拆成 32 个 2-bit 变量，权重由 `aux` 派生：

```text
S[i] = ((((aux_w[i & 7] ^ (i * 0x1e3779b9)) * 0x5ebca6b)
          << 1 >> 25) & 0x7f) + 1
```

数据区保存 48 行系数和 48 个目标，程序要求：

```text
|sum_t S[t] * D[k][t] * x_t - W[k]|_2897 <= 4
```

令 `v_j = 2*x_j - 3`，将模方程、变量约束和目标行构造为 Kannan 嵌入格，LLL 规约后回代 48 行，得到：

```text
x2 = 5138717b000f5439
feedback2 = 76f41a5eef881249ecd07d4f1cbb4e60b5b2c395c61fc92ac4b88117406acd5a
```

### Epoch 3

主程序为 RegVM。数据区前 28 个 64 位整数为模数，要求输入 `x3` 恰好整除其中 18 个；随后执行 64 位双射并比较目标 `0x7188f63091cc153f`：

```text
x += 0x9e3779b97f4a7c15
x *= 0xbf58476d1ce4e5b9
x ^= x >> 31
x = rol64(x, 17)
x *= 0x94d049bb133111eb
x ^= x >> 29
x += 0xd1b54a32d192ed03
```

逆序执行减法、奇数乘法逆、xorshift 逆和循环右移，得到：

```text
x3 = fb9ae2acbc000000
feedback3 = 556199c07f3d56f920ed97dc7a78e6ff3c1a170b88009906ada4ff1df01f7596
```

### Epoch 4

主程序为 StackVM。令 `a = u32(input[32:36])`、`b = u32(input[36:40])`，数据区给出 `c0..c4` 与模数 `p = 251^3 = 15813251`，程序验证：

```text
t = a^2 + c0*a + c1
t^2 + c2*a*t + c3*a + c4 = 0 (mod p)
(a ^ b) & 0xff = input[0]
```

先在模 251 下求根，再逐级 Hensel 提升到 `251^3`。低 8 位约束确定 `b` 的低字节，剩余 24 位通过下一 epoch 探针记录 HMAC 定界。得到：

```text
a = 719740
b = 12151041
x4 = 7cfb0a000169b900
feedback4 = d7ae5788fa506d894bb416b9bde94f5f3a82470972c87b697f5e60f86fcb752a
```

### Epoch 5

主程序为 RV32IM。数据区有 16 组 128 位常数 `v_i` 和 16 组 80 位常数 `u_i`，模数 `P = 2^127 - 1`，要求：

```text
((v_i * k) mod P) >> 48 = u_i
k ^ k2 ^ input[8:12] = 0
```

取 6 组方程，将余数中心化后构造 8 维 Kannan 嵌入格，LLL 规约得到 `k = 0x6b23b778`。由前序输入低 32 位 `0xae269493` 得到 `k2 = 0xc50523eb`：

```text
x5 = 78b7236beb2305c5
feedback5 = 461703218581e97f74b1071201766adc50c004afb43d210ab65f6c5bb36231d4
```

### Epoch 6

主程序为 RegVM。数据区保存 1024 条 GF(2) 方程 `parity(mask_i & x) = label_i`，程序要求前 64 条错误数小于 12。数据区实际上保留了全部 1024 条方程，随机抽取 64 条做 GF(2) 高斯消元，再回代统计错误数。达到最小错误数 58 时得到：

```text
x6 = 0x81b7a66eb49bd083
feedback6 = 6c9cd76e2b4e394afefb3be12b986043b8e72004fc5295736723ceeab8f1ea42
```

### Epoch 7

主程序为 StackVM。输入块拆成 32 个 2-bit 数字，数据区给出两组各 32 个 64 位权值和两个目标，要求：

```text
sum(d_i * w0_i) = t0
sum(d_i * w1_i) = t1
```

构造 35 维双目标 Kannan 嵌入格并做 LLL 规约，得到：

```text
x7 = 7736efffb2f07a40
```

## 最终验证

8 个 epoch 的输出拼接后，主进程会收集 5 个 worker 的状态摘要，并与前序累加器、`feedback6` 和最后一关的常量做聚合校验。原始 `challenge` 使用 `verify.py` 验证：

```bash
python verify.py
```

输出：

```text
payload=7d42126ff8d8291b939426ae4a818a2b5138717b000f5439fb9ae2acbc0000007cfb0a000169b90078b7236beb2305c583d09bb46ea6b7817736efffb2f07a40
flag{LOCAL_TEST_OK}
```

脚本会先校验 ELF、`.text` 和记录表摘要，再解压原始附件并运行 `challenge`。Linux 环境若已有 `/flag` 会直接运行；否则使用 Alpine 容器注入本地测试标记完成验证。
