# 无声回显 WriteUp

## 1. 附件与协议

附件包含 `incident_c2_v2.pcap` 和 `sysmon_v2.jsonl`。完整脚本为 `solve.py`，依赖 `scapy` 与 `Pillow`。

题面给出的帧与分片格式：

```text
帧：  magic(4)=7KQZ | version(1)=03 | type(1) | seq(2) | nonce(12) |
      cipher_len(2) | ciphertext | hmac_sha256(32)
分片：<implant-short>.<session>.<seq>.<total>.<chunk>.<crc32>.sync.<domain>
容器：BND2 | salt(16) | nonce(12) | cipher_len(4) | ciphertext | HMAC(32)
```

## 2. 定位真实攻击链

在 Sysmon 中筛选 `WS-FIN-07` 的相关事件，可确定：

```text
受害主机：WS-FIN-07（10.26.9.82）
C2：198.51.100.82:8443
外传会话：wsf079c3.b6878a6e
loader SHA-256：46a2da7160dfdbc413821e060099a3415a8edaa78323df4201890bc0b1eae216
```

从真实 loader 响应中提取配置：

```json
{"c2":"edge-sync-services.net","campaign_id":"FIN-EMBER-260912","enabled":true,"profile":"finance-edge"}
```

同时可恢复尾部 zlib 流中的密钥派生说明。

## 3. 还原 seed 并爆破迭代次数

正常 NTP 请求的秒数与抓包时间存在固定偏移，两个异常传输时间戳为：

```text
01a16156ffe3e1c5
5219d80aa9cc6e2a
```

依据 Sysmon 的真实 DNS 事件匹配应答，按分片序号 0 到 15 取 TTL 低字节：

```text
9aa618151eefbcd04b70f6202bd2dead
```

loader SHA-256 的中间 16 字节为：

```text
5a8edaa78323df4201890bc0b1eae216
```

三者异或得到：

```text
seed = c189a3e4622f825718e025ea33f45291
SHA256(seed)[:8] = 767d82e687f50fcf
```

结果与 Sysmon 中的 `seed_ok` 完全一致。对迭代次数 `16000 <= n < 20000` 爆破，能够把第一帧解密为合法 JSON 的值是：

```text
n = 16197
```

## 4. 解密 C2 会话

第一帧给出 `client_nonce`：

```text
5a931093ef520c340348803e8238b268
```

第二帧给出 `server_nonce`：

```text
69d7556ed2b0905df883574b56bb7d2d
```

按题面协议逐帧派生密钥后，7 帧明文全部恢复。第 7 帧泄露：

```text
bundle_password = Maple!Harbor#5322
bundle_iter     = 25000
```

## 5. DNS 重组与 BND2 解密

按会话名匹配 268 个 DNS 分片，使用 CRC32 过滤伪分片，再按序号拼接并做 Base32 解码。容器以 `BND2` 开头，salt 为 16 字节、nonce 为 12 字节、密文长度字段为 6275。

以 `bundle_password` 和 `bundle_iter` 生成 64 字节 material，验证 HMAC 后解密得到 ZIP，包含：

```text
incident_report.txt
host_inventory.txt
screen_capture.png
```

## 6. 提取最终 flag

截图可见部分为：

```text
flag{EVIDENCE_CHA5N_
```

按行优先、RGB 三通道最低位 MSB-first 读取，先得到 `LSB1`、两字节大端长度 `0x0014`，随后 20 字节载荷为：

```text
BEATS_ORACLE_260912}
```

拼接得到最终 flag：

```text
flag{EVIDENCE_CHA5N_BEATS_ORACLE_260912}
```
