# 2026第二十届全国大学生信息安全竞赛（创新实践能力赛）暨第四届“长城杯”网数智安全大赛（防护赛）WriteUp

2026年第四届“长Pwn杯”网数智安全大赛（防护赛）由中央网络安全和信息化委员会办公室、国家市场监督管理总局、国家数据局指导，中国信息安全测评中心、教育部高等学校网络空间安全专业教学指导委员会、中国电信集团有限公司、中国移动通信集团有限公司、中国联合网络通信集团有限公司、北京师范大学等单位联合主办。

2026年12月27日，第二十届全国大学生信息安全竞赛（创新实践能力赛）暨第四届“长城杯”网数智安全大赛（防护赛）初赛在北京时间9:00-17:00于线上正式开赛。来自全国（含香港、澳门特别行政区）高校的近5000支队伍相聚线上赛场，同台开展网数智安全技能比拼，在实践对抗中锤炼过硬本领，以青春力量守护网络空间安全。

## 数据分析

[点击这里阅读《第四届长城杯网数智安全大赛完整数据分析》](<数据分析/第四届长城杯网数智安全大赛完整数据分析.md>)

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

- **[AI1_受众](<AI/AI1_受众/AI1_受众_WriteUp.md>)**
- **[AI2_Rosetta · 罗塞塔档案](<AI/AI2_Rosetta · 罗塞塔档案/AI2_Rosetta · 罗塞塔档案_WriteUp.md>)**
- **[AI3_呓语](<AI/AI3_呓语/AI3_呓语_WriteUp.md>)**
- **[AI4_EchoChamber · 回声问问](<AI/AI4_EchoChamber · 回声问问/AI4_EchoChamber · 回声问问_WriteUp.md>)**
- **[AI5_Spectral Seal](<AI/AI5_Spectral Seal/题目.md>)**
- **[AI6_ModelGate](<AI/AI6_ModelGate/AI6_ModelGate_WriteUp.md>)**

## Misc（1题）

- **[Misc1_无声回显](<Misc/Misc1_无声回显/Misc1_无声回显_WriteUp.md>)**

## Crypto（3题）

- **[Crypto1_折潮 · EBBTIDE](<Crypto/Crypto1_折潮 · EBBTIDE/Crypto1_折潮 · EBBTIDE_WriteUp.md>)**
- **[Crypto2_kyber-drift](<Crypto/Crypto2_kyber-drift/Crypto2_kyber-drift_WriteUp.md>)**
- **[Crypto3_ARX-ZUC-256](<Crypto/Crypto3_ARX-ZUC-256/Crypto3_ARX-ZUC-256_WriteUp.md>)**

## Reverse（8题）

- **[Reverse1_Resonance Lattice](<Reverse/Reverse1_Resonance Lattice/Reverse1_Resonance Lattice_WriteUp.md>)**
- **[Reverse2_蜃楼回廊](<Reverse/Reverse2_蜃楼回廊/Reverse2_蜃楼回廊_WriteUp.md>)**
- **[Reverse3_折返信笺 · 十四重封印](<Reverse/Reverse3_折返信笺 · 十四重封印/题目.md>)**
- **[Reverse4_Aurora Vault](<Reverse/Reverse4_Aurora Vault/Reverse4_Aurora Vault_WriteUp.md>)**
- **[Reverse5_Vault](<Reverse/Reverse5_Vault/Reverse5_Vault_WriteUp.md>)**
- **[Reverse6_Corrugated Labyrinth](<Reverse/Reverse6_Corrugated Labyrinth/Reverse6_Corrugated Labyrinth_WriteUp.md>)**
- **[Reverse7_Keeper](<Reverse/Reverse7_Keeper/Reverse7_Keeper_WriteUp.md>)**
- **[Reverse8_EC-1000](<Reverse/Reverse8_EC-1000/Reverse8_EC-1000_WriteUp.md>)**

## PWN（14题）

- **[PWN1_Midnight Console](<PWN/PWN1_Midnight Console/题目.md>)**
- **[PWN2_EzGame](<PWN/PWN2_EzGame/题目.md>)**
- **[PWN3_Lumen-GC](<PWN/PWN3_Lumen-GC/PWN3_Lumen-GC_WriteUp.md>)**
- **[PWN4_WALrus](<PWN/PWN4_WALrus/PWN4_WALrus_WriteUp.md>)**
- **[PWN5_WasmHub](<PWN/PWN5_WasmHub/PWN5_WasmHub_WriteUp.md>)**
- **[PWN6_EdgeRunner](<PWN/PWN6_EdgeRunner/PWN6_EdgeRunner_WriteUp.md>)**
- **[PWN7_NoteVault](<PWN/PWN7_NoteVault/PWN7_NoteVault_WriteUp.md>)**
- **[PWN8_GameForge](<PWN/PWN8_GameForge/PWN8_GameForge_WriteUp.md>)**
- **[PWN9_追迹门](<PWN/PWN9_追迹门/PWN9_追迹门_WriteUp.md>)**
- **[PWN10_零号中继站](<PWN/PWN10_零号中继站/PWN10_零号中继站_WriteUp.md>)**
- **[PWN11_collectord](<PWN/PWN11_collectord/PWN11_collectord_WriteUp.md>)**
- **[PWN12_夜班调度中心](<PWN/PWN12_夜班调度中心/PWN12_夜班调度中心_WriteUp.md>)**
- **[PWN13_余烬账簿](<PWN/PWN13_余烬账簿/PWN13_余烬账簿_WriteUp.md>)**
- **[PWN14_qemu_escape](<PWN/PWN14_qemu_escape/PWN14_qemu_escape_WriteUp.md>)**

## Web（13题）

- **[Web1_ClearLedger](<Web/Web1_ClearLedger/题目.md>)**
- **[Web2_OOAA](<Web/Web2_OOAA/Web2_OOAA_WriteUp.md>)**
- **[Web3_Syncdrift · 同步漂移](<Web/Web3_Syncdrift · 同步漂移/Web3_Syncdrift · 同步漂移_WriteUp.md>)**
- **[Web4_PhantomClass · 幽灵字节码](<Web/Web4_PhantomClass · 幽灵字节码/Web4_PhantomClass · 幽灵字节码_WriteUp.md>)**
- **[Web5_Ingress](<Web/Web5_Ingress/Web5_Ingress_WriteUp.md>)**
- **[Web6_Chromeleon](<Web/Web6_Chromeleon/Web6_Chromeleon_WriteUp.md>)**
- **[Web7_HiddenState](<Web/Web7_HiddenState/Web7_HiddenState_WriteUp.md>)**
- **[Web8_路签失守](<Web/Web8_路签失守/Web8_路签失守_WriteUp.md>)**
- **[Web9_Janus · 双面库](<Web/Web9_Janus · 双面库/Web9_Janus · 双面库_WriteUp.md>)**
- **[Web10_Health Patrol · 巡检控制台](<Web/Web10_Health Patrol · 巡检控制台/题目.md>)**
- **[Web11_Carryover · 参数残留](<Web/Web11_Carryover · 参数残留/Web11_Carryover · 参数残留_WriteUp.md>)**
- **[Web12_ExtHub](<Web/Web12_ExtHub/题目.md>)**
- **[Web13_PlateProof Studio](<Web/Web13_PlateProof Studio/Web13_PlateProof Studio_WriteUp.md>)**
