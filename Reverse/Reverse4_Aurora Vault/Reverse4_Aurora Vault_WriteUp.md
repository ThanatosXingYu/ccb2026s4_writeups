# Aurora Vault Writeup

## 摘要

本地附件包含 TypeFoundry 加密的 `app_var1.php` 与 `foundry_loader.so`。加载器在 PHP 8.4 NTS 下注册 `tf_handle()`，`/activate` 接口负责校验 20 位授权码，校验通过后调用保管库函数返回 flag。

`/debug` 返回的 `CRC32 == 0x41424344` 是干扰信息，实际校验使用 14 轮四字 ARX 变换。

## 授权码校验

合法字符表为：

```text
23456789ABCDEFGHJKMNPQRSTUVWXYZ
```

授权码按 7、7、6 字符切分，分别按 base 31 折叠为 `k1`、`k2`、`k3`。初始状态为：

```text
W0 = [k1, k2, k3, 0x26a1aff2]
```

第 `i` 轮的循环移位量从 `((4*i) & 0xf) + 11` 开始，连续取四个值。单轮变换为：

```text
s0  = w0 + w1
t0  = ROL32(s0 ^ w1, r0)
s2  = w2 + w3
t2  = ROL32(s2 ^ w3, r1)

nw0 = t0 + s2
nw3 = ROL32(nw0 ^ t0, r2)
nw1 = s0 + t2
nw2 = ROL32(nw1 ^ s0, r3)
```

14 轮后的目标状态为：

```text
[0x65412df8, 0x55c005aa, 0x11a0db23, 0xf80c8f27]
```

从目标状态逆推 14 轮，得到：

```text
k1 = 0x67216b25
k2 = 0x9b4e8032
k3 = 0x1a3139d4
w3 = 0x26a1aff2
```

按 7、7、6 字符进行 base 31 编码，得到本地变体可用授权码：

```text
3YFJED54Y2E4ZQHCUK56
```

## 验证

`solve.py` 完成目标状态逆推、base 31 编码，并在 Docker 镜像 `ccb-aurora-php84:local` 可用时调用本地加载器复验。临时解压目录位于 `.ctf-work/tmp/`。

实际输出：

```text
license=3YFJED54Y2E4ZQHCUK56
flag=flag{JLKtKGOg7qjVam5OhtwgPkYftfiHQMcCk8P3d0Tp}
```
