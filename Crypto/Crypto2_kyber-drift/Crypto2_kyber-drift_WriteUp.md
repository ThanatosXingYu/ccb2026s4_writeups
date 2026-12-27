# kyber-drift WriteUp

> 题目：kyber-drift（200 PT / CRYPTO）  
> 附件：`crypto.py`、`interface.md`  *

## 0. 一句话思路

利用 `/measure` 的分组计时接口，用两组“单系数探针”恢复 256 个三值 secret 系数；再计算环上的 `v - s·u`，解出 KEM 消息并派生会话密钥，通过 HMAC 验证后解密 `ct`。

## 1. 接口与密码流程

`/params` 返回：

- `q = 3329`，`n = 256`，`d = 4`，`eta = 1`，`rho = "20261130"`；
- 长度 256 的 `t、u、v`；
- 38 字节的 `ct`（密文）和 32 字节的 `tag`（HMAC-SHA256）。

`crypto.py` 给出了完整的消息层处理：

1. `decode_bits(c)`：把 `v - s·u` 的每个系数按居中区间判定为 0/1；
2. `pack_bits(bits)`：按低位优先打包成 32 字节消息 `m`；
3. `derive_key(m, t) = SHA256(b"kyber-drift-v1" + SHA256(m + bytes_of_ints(t)))`；
4. `verify(tag, ct, key)`：检查 `HMAC-SHA256(key, ct) == tag`；
5. `decrypt(ct, key)`：用 `SHA256(key + i.to_bytes(4, "big"))` 生成逐字节密钥流，异或解密 `ct`。

因此，只要能恢复 secret 多项式 `s`，就能得到：

```
c   = (v - s*u) mod q      # 环 Z_q[x]/(x^256 + 1)
m   = pack_bits(decode_bits(c))
key = derive_key(m, t)
flag = decrypt(ct, key)
```

目标明确为：从 `/measure` 的计时侧信道恢复 `s`。

## 2. 从黑盒计时恢复 secret

### 2.1 基线与分组

`/measure` 接收 256 个系数 `p` 和采样次数 `samples`，把 `p` 的相邻 4 个系数分为 64 组，返回 64 × samples 个纳秒值。每个计时值对应“一组 4 个系数”的处理时间。

先把 `p` 全部设为 1。此时 64 组的样本均值都在 `10^3` ns 量级（本次运行最大约 `1159` ns），相当于没有额外触发分支。

### 2.2 单系数隔离探针

若每次只在每组的一个固定位置 `j` 上做文章、其余系数都保持为 1：

```
for j in range(4):
    p = [1] * 256
    for i in range(j, 256, 4):
        p[i] = probe_value
```

那么每组耗时只可能由该组第 `j` 个 secret 系数引起。实测 `probe_value = 0` 与 `probe_value = q - 1 = 3328` 时，一些组的均值会从约 `0.36` μs 跳到至少约 `485` μs（最低约一个计时单位 ≈517 μs，部分组会更高）；其余组仍保持在 `1` μs 以下。以 `100000` ns 为阈值即可稳定区分“触发”和“安静”：

```
trigger = 1 if group_mean > 100000 else 0
```

一次请求同时测出该位置上 64 个组的触发标志；4 个位置 × 2 个探针值一共只需 8 次 `/measure` 请求（每次 `samples = 16`）。

### 2.3 两个探针的语义

记：

- `z_i`：第 `i` 个系数单独置为 0、其余置为 1 时的触发标志；
- `w_i`：第 `i` 个系数单独置为 `q-1`、其余置为 1 时的触发标志。

对 256 个系数完整测量后得到：

| `(z_i, w_i)` | 系数个数 | 恢复出的 `s_i` |
| ------------ | --------:| --------------:|
| (0, 0)       | 50       | +1             |
| (0, 1)       | 130      | 0              |
| (1, 0)       | 0        | 不会出现       |
| (1, 1)       | 76       | -1             |

观察与结论：

- 实测中 `(1, 0)` 从未出现，即 `z_i = 1 ⇒ w_i = 1`。两个探针不是独立比特，而是对三值 secret 的两次单调判断，恰好把 256 个系数分成三类。
- 假设 secret 来自 `eta = 1` 的小系数分布（系数取值 `{-1, 0, 1}`），对这三类到三个取值的 6 种置换逐一试算，只有下表能通过最后的 HMAC 校验：

| `s_i` | `z_i`（探针值 0） | `w_i`（探针值 `q-1`） |
| -----:| -----------------:| ---------------------:|
| +1    | 0                 | 0                     |
| 0     | 0                 | 1                     |
| -1    | 1                 | 1                     |

- 作为可加性检查，把 `p` 全部置 0 时，每组耗时约等于该组 4 个 `z_i` 之和。例如第 0 组的 `s = [0, -1, -1, +1]`、`z = [0, 1, 1, 0]`，整组耗时约 2 个触发单位，与逐系数叠加模型一致。

上述特征符合实现中存在“与 secret 和输入系数相关的条件分支”的可变时间路径：在 `p_i = 0` 与特殊值 `p_i = q-1` 上分别暴露了 secret 的两个阈值信息。这里不依赖对服务端源码的猜测，探针表本身已经足以恢复 `s`。

### 2.4 恢复出的 secret

三值分布为 `-1: 76，0: 130，+1: 50`。按 `s[0:256]` 展开（每行 32 个，`+` 表示 `+1`，`-` 表示 `-1`）：

```text
  0: 0--+-000-0+0-0-++00-00-000--++00
 32: 000--+----000+--0000+0++--+0--0-
 64: 0000-0000+0--0++-000+0--0-0+--+0
 96: 0000-000+++0+00+-0-+00-0+0-0+0++
128: 000+---+000---0--0-00++-00--0000
160: -++--0-0+-0-000+0++0000000+000-0
192: 0--000-0+--0000-0+0+-0--000-++0+
224: 000-000-00+00000-+++0---0-0---+0
```

## 3. 解密并验证

在 `Z_q[x]/(x^256 + 1)` 中计算负循环卷积 `s*u`，再令 `c = (v - s*u) mod q`，调用附件中的 `decode_bits`、`pack_bits`、`derive_key`：

其中 `tag` 通过 `verify(tag, ct, key)` 校验，说明恢复出的 `s`、KEM 消息和会话密钥全部正确。注意 `ct` 为 38 字节，比 KEM 消息的 32 字节更长，但 `decrypt` 是流式异或，可以解密任意长度的 `ct`。

`/probe` 只返回 `{"ok": true}`，不返回耗时，对本题没有帮助。

## 4. 完整利用脚本

完整脚本：

```python
#!/usr/bin/env python3
"""kyber-drift solver (Python standard library only).

Recover the Kyber-style secret polynomial from the /measure timing oracle,
then decrypt the params ciphertext and verify it with the supplied HMAC tag.

Usage:
    python exp.py <base-url>
"""
import json
import statistics
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

if len(sys.argv) != 2:
    raise SystemExit("usage: python exp.py <base-url>")
BASE = sys.argv[1].rstrip("/")
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "kyber-drift"))
import crypto  # noqa: E402

SAMPLES = 16
THRESHOLD_NS = 100_000


def request_json(path, body=None, tries=8):
    data = None if body is None else json.dumps(body).encode()
    headers = {"Content-Type": "application/json"}
    for attempt in range(tries):
        try:
            req = urllib.request.Request(BASE + path, data=data, headers=headers)
            with urllib.request.urlopen(req, timeout=90) as resp:
                return json.load(resp)
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            if attempt == tries - 1:
                raise
            print(f"[!] request failed ({exc!r}), retrying...", file=sys.stderr)
            time.sleep(2.0 + attempt * 2.0)


def group_means(p, samples=SAMPLES):
    result = request_json("/measure", {"p": p, "samples": samples})
    times = result["times"]
    assert result["g"] == 64 and result["s"] == samples and len(times) == 64 * samples
    return [statistics.mean(times[g * samples:(g + 1) * samples]) for g in range(64)]


def measure_probe(position, value):
    """Return 64 binary indicators: probe every group at one position."""
    vector = [1] * 256
    for i in range(position, 256, 4):
        vector[i] = value
    means = group_means(vector)
    return [1 if m > THRESHOLD_NS else 0 for m in means], means


def describe(bits, means):
    hot = [m for b, m in zip(bits, means) if b]
    cold = [m for b, m in zip(bits, means) if not b]
    def rng(xs):
        return "n/a" if not xs else f"{min(xs):.0f}..{max(xs):.0f} ns"
    return f"trigger={rng(hot)} quiet={rng(cold)}"


def negacyclic_mul(a, b, q):
    """Polynomial multiplication in Z_q[x] / (x^256 + 1)."""
    n = len(a)
    out = [0] * n
    for i, ai in enumerate(a):
        if ai == 0:
            continue
        for j, bj in enumerate(b):
            if i + j >= n:
                out[i + j - n] -= ai * bj
            else:
                out[i + j] += ai * bj
    return [x % q for x in out]


def main():
    params = request_json("/params")
    q, n = params["q"], params["n"]
    t, u, v = params["t"], params["u"], params["v"]
    ct, tag = bytes.fromhex(params["ct"]), bytes.fromhex(params["tag"])
    print(f"[*] params: q={q} n={n} version={params['version']} ct={len(ct)}B")

    # Calibration: all-ones input should have no secret-dependent timing.
    baseline = group_means([1] * 256)
    print(f"[*] all-ones baseline: max mean={max(baseline):.1f} ns")

    z_by_pos, w_by_pos = {}, {}
    for pos in range(4):
        z_by_pos[pos], z_raw = measure_probe(pos, 0)
        print(f"[*] zero probe position {pos}: {sum(z_by_pos[pos])} triggers, {describe(z_by_pos[pos], z_raw)}")
        time.sleep(1.0)
        w_by_pos[pos], w_raw = measure_probe(pos, q - 1)
        print(f"[*] -1   probe position {pos}: {sum(w_by_pos[pos])} triggers, {describe(w_by_pos[pos], w_raw)}")
        time.sleep(1.0)

    z = [z_by_pos[i % 4][i // 4] for i in range(n)]
    w = [w_by_pos[i % 4][i // 4] for i in range(n)]

    # (zero-probe, minus-one-probe) -> secret coefficient
    mapping = {(0, 0): 1, (0, 1): 0, (1, 1): -1}
    s = []
    for i in range(n):
        pair = (z[i], w[i])
        if pair not in mapping:
            raise RuntimeError(f"inconsistent timing pair {pair} at coefficient {i}")
        s.append(mapping[pair])

    print(f"[*] recovered s distribution: "
          f"-1:{s.count(-1)} 0:{s.count(0)} +1:{s.count(1)}")
    pairs = {(a, b): sum(1 for x, y in zip(z, w) if (x, y) == (a, b))
             for a in (0, 1) for b in (0, 1)}
    print(f"[*] timing pairs (z,w): {pairs}")

    prod = negacyclic_mul(s, u, q)
    centered = [(v[i] - prod[i]) % q for i in range(n)]
    message = crypto.pack_bits(crypto.decode_bits(centered))
    key = crypto.derive_key(message, t)
    assert crypto.verify(tag, ct, key), "HMAC verification failed"

    flag = crypto.decrypt(ct, key)
    print(f"[+] KEM message: {message.hex()}")
    print(f"[+] session key: {key.hex()}")
    print(f"[+] flag: {flag.decode(errors='replace')}")

    save = {
        "params": params,
        "secret": s,
        "message_hex": message.hex(),
        "key_hex": key.hex(),
        "flag": flag.decode(errors="replace"),
        "zero_triggers_by_pos": {str(k): sum(v) for k, v in z_by_pos.items()},
        "minus_one_triggers_by_pos": {str(k): sum(v) for k, v in w_by_pos.items()},
    }
    (HERE / "result.json").write_text(json.dumps(save, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
```

运行方式：

```bash
python solve.py
```

## 5. 复现输出

```text
[*] params: q=3329 n=256 version=1 ct=38B
[*] all-ones baseline: max mean=1159.3 ns
[*] zero probe position 0: 21 triggers, trigger=519349..4882269 ns quiet=380..390 ns
[*] -1   probe position 0: 53 triggers, trigger=484772..4916781 ns quiet=382..646 ns
[*] zero probe position 1: 14 triggers, trigger=516838..4572612 ns quiet=374..386 ns
[*] -1   probe position 1: 53 triggers, trigger=486111..3773673 ns quiet=386..388 ns
[*] zero probe position 2: 20 triggers, trigger=517720..3755637 ns quiet=372..389 ns
[*] -1   probe position 2: 50 triggers, trigger=484971..3766618 ns quiet=384..554 ns
[*] zero probe position 3: 21 triggers, trigger=516759..3758632 ns quiet=356..598 ns
[*] -1   probe position 3: 50 triggers, trigger=485613..4880320 ns quiet=361..597 ns
[*] recovered s distribution: -1:76 0:130 +1:50
[*] timing pairs (z,w): {(0, 0): 50, (0, 1): 130, (1, 0): 0, (1, 1): 76}
```

> 输出中不同触发组的耗时上限有所差别，但触发组的最低值仍在约 `4.8×10^5` ns，与安静组拉开两个数量级以上，不影响阈值判定。

## 6. 修复思路

- 处理 secret 时必须恒时：不要根据 secret（或 `secret + input`）的值走不同的分支、循环次数、提前返回路径；
- 对需要条件产生的中间值使用掩码/算术选择，避免 `if` 直接依赖 secret；
- 计时侧信道需要多次采样求均值才能发现，加随机延迟通常只能提高方差，不能消除稳定偏置，应优先消除数据相关的时间差；
- 若接口用于黑盒服务，应避免把高分辨率的逐组内部计时直接返回给调用方。
