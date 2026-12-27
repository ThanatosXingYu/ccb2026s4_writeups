# 2026第二十届全国大学生信息安全竞赛（创新实践能力赛）暨第四届“长城杯”网数智安全大赛（防护赛）WriteUp

2026年第四届“长Pwn杯”网数智安全大赛（防护赛）由中央网络安全和信息化委员会办公室、国家市场监督管理总局、国家数据局指导，中国信息安全测评中心、教育部高等学校网络空间安全专业教学指导委员会、中国电信集团有限公司、中国移动通信集团有限公司、中国联合网络通信集团有限公司、北京师范大学等单位联合主办。

2026年12月27日，第二十届全国大学生信息安全竞赛（创新实践能力赛）暨第四届“长城杯”网数智安全大赛（防护赛）初赛在北京时间9:00-17:00于线上正式开赛。来自全国（含香港、澳门特别行政区）高校的近5000支队伍相聚线上赛场，同台开展网数智安全技能比拼，在实践对抗中锤炼过硬本领，以青春力量守护网络空间安全。

本仓库按类别分目录，每题一个文件夹，统一结构：

- `题目.md`：平台题目描述
- `附件/`：平台原始附件与 `附件说明.md`（附件名、大小、MD5）；仅平台提供附件的题目包含该目录
- `<题目名>_WriteUp.md`：题解
- `exp.py`、`solve.py`、`exp.c`、`build.sh` 等：题解对应脚本

无附件题目不创建 `附件/` 目录。

## 题目分布

| 分类 | 题目数 |
| --- | ---: |
| AI | 6 |
| Misc | 1 |
| Crypto | 3 |
| Reverse | 8 |
| PWN | 14 |
| Web | 13 |
| **合计** | **45** |

## AI（6题）

- **[AI1_受众](<AI/AI1_受众/题目.md>)**
- **[AI2_Rosetta · 罗塞塔档案](<AI/AI2_Rosetta · 罗塞塔档案/题目.md>)**
- **[AI3_呓语](<AI/AI3_呓语/题目.md>)**
- **[AI4_EchoChamber · 回声问问](<AI/AI4_EchoChamber · 回声问问/题目.md>)**
- **[AI5_Spectral Seal](<AI/AI5_Spectral Seal/题目.md>)**
- **[AI6_ModelGate](<AI/AI6_ModelGate/题目.md>)**

## Misc（1题）

- **[Misc1_无声回显](<Misc/Misc1_无声回显/题目.md>)**

## Crypto（3题）

- **[Crypto1_折潮 · EBBTIDE](<Crypto/Crypto1_折潮 · EBBTIDE/题目.md>)**
- **[Crypto2_kyber-drift](<Crypto/Crypto2_kyber-drift/题目.md>)**
- **[Crypto3_ARX-ZUC-256](<Crypto/Crypto3_ARX-ZUC-256/题目.md>)**

## Reverse（8题）

- **[Reverse1_Resonance Lattice](<Reverse/Reverse1_Resonance Lattice/题目.md>)**
- **[Reverse2_蜃楼回廊](<Reverse/Reverse2_蜃楼回廊/题目.md>)**
- **[Reverse3_折返信笺 · 十四重封印](<Reverse/Reverse3_折返信笺 · 十四重封印/题目.md>)**
- **[Reverse4_Aurora Vault](<Reverse/Reverse4_Aurora Vault/题目.md>)**
- **[Reverse5_Vault](<Reverse/Reverse5_Vault/题目.md>)**
- **[Reverse6_Corrugated Labyrinth](<Reverse/Reverse6_Corrugated Labyrinth/题目.md>)**
- **[Reverse7_Keeper](<Reverse/Reverse7_Keeper/题目.md>)**
- **[Reverse8_EC-1000](<Reverse/Reverse8_EC-1000/题目.md>)**

## PWN（14题）

- **[PWN1_Midnight Console](<PWN/PWN1_Midnight Console/题目.md>)**
- **[PWN2_EzGame](<PWN/PWN2_EzGame/题目.md>)**
- **[PWN3_Lumen-GC](<PWN/PWN3_Lumen-GC/题目.md>)**
- **[PWN4_WALrus](<PWN/PWN4_WALrus/题目.md>)**
- **[PWN5_WasmHub](<PWN/PWN5_WasmHub/题目.md>)**
- **[PWN6_EdgeRunner](<PWN/PWN6_EdgeRunner/题目.md>)**
- **[PWN7_NoteVault](<PWN/PWN7_NoteVault/题目.md>)**
- **[PWN8_GameForge](<PWN/PWN8_GameForge/题目.md>)**
- **[PWN9_追迹门](<PWN/PWN9_追迹门/题目.md>)**
- **[PWN10_零号中继站](<PWN/PWN10_零号中继站/题目.md>)**
- **[PWN11_collectord](<PWN/PWN11_collectord/题目.md>)**
- **[PWN12_夜班调度中心](<PWN/PWN12_夜班调度中心/题目.md>)**
- **[PWN13_余烬账簿](<PWN/PWN13_余烬账簿/题目.md>)**
- **[PWN14_qemu_escape](<PWN/PWN14_qemu_escape/题目.md>)**

## Web（13题）

- **[Web1_ClearLedger](<Web/Web1_ClearLedger/题目.md>)**
- **[Web2_OOAA](<Web/Web2_OOAA/题目.md>)**
- **[Web3_Syncdrift · 同步漂移](<Web/Web3_Syncdrift · 同步漂移/题目.md>)**
- **[Web4_PhantomClass · 幽灵字节码](<Web/Web4_PhantomClass · 幽灵字节码/题目.md>)**
- **[Web5_Ingress](<Web/Web5_Ingress/题目.md>)**
- **[Web6_Chromeleon](<Web/Web6_Chromeleon/题目.md>)**
- **[Web7_HiddenState](<Web/Web7_HiddenState/题目.md>)**
- **[Web8_路签失守](<Web/Web8_路签失守/题目.md>)**
- **[Web9_Janus · 双面库](<Web/Web9_Janus · 双面库/题目.md>)**
- **[Web10_Health Patrol · 巡检控制台](<Web/Web10_Health Patrol · 巡检控制台/题目.md>)**
- **[Web11_Carryover · 参数残留](<Web/Web11_Carryover · 参数残留/题目.md>)**
- **[Web12_ExtHub](<Web/Web12_ExtHub/题目.md>)**
- **[Web13_PlateProof Studio](<Web/Web13_PlateProof Studio/题目.md>)**
