# Camera Firmware Modernization (Open Camera Side-Load Research)

面向老式数码相机的**固件现代化改造**研究与工程工具库。

## 核心工程红线（Safety-First Principles）

1. **SD 卡外挂 / 内存驻留优先**：尽可能不修改机内 Flash，拔卡或断电即可 100% 恢复原厂状态。
2. **严禁无反馈、无回退盲刷**：在打通可观测反馈通道（SD 日志 / USB 只读转储 / 屏幕 OSD 输出）与可靠回退方案前，**禁止任何机内 Flash / EEPROM 写入操作**。
3. **洁净室工具链（Clean-Room Tooling）**：仓库仅包含自主编写的分析脚本、文档与元数据，**绝不提交任何厂商版权固件二进制文件**（已通过 `.gitignore` 严格隔离）。

---

## 当前目标机身：Fujifilm FinePix F800EXR（v1.02，内部代号 `t800`）

| 阶段 | 状态 | 核心产出 |
|---|---|---|
| **Phase 0：纯离线固件体检与 Go/No-Go 裁决** | 已完成 | 100% 校验和破解、Method-4 LZSS 完整解压、四项门禁裁决 → [docs/phase0_f800exr_report.md](docs/phase0_f800exr_report.md) |
| **Phase 0.5：ARMv7 VMA 校准、入口追踪与功能锚点** | 已完成 | 校准 3 个核心镜像基址、识别 6+ 个 RTOS API、锁定 `usbcont` 113 项工厂命令表、确认 `mujin`/`TGKAI` EEPROM 门控 → [docs/phase0_5_deep_analysis.md](docs/phase0_5_deep_analysis.md) |
| **Phase 0.6：开源对照与潜在升级点全景测绘** | 已完成 | 对照 FujiHack/FujiMod 梳理 Tier 0~2 升级路线（零刷机 Wi-Fi `192.168.0.1:15740` PTP/IP、XPAN 空闲 `aspect=3` 槽位、胶片空闲槽位 `1/2/4`、1080p 录像表） → [docs/phase0_6_upgrade_opportunities.md](docs/phase0_6_upgrade_opportunities.md) |
| **Phase 0.7：24 项现代化升级全景目录（对标六大开源生态）** | 已完成 | 对标 FujiMod / CHDK / Magic Lantern / OpenMemories / Nikon Hacker，完成 7 大领域 24 项可行升级（含 44 级 Step Zoom、微秒长曝光表、Snap Focus、现代 Wi-Fi RAW 传图等）与 4 项避坑边界 → [docs/modernization_catalog.md](docs/modernization_catalog.md) |
| **Phase 1：真机零风险只读探测与备份** | 待上机 | 回家后按清单采集机身版本与 USB/PTP 信息 → [docs/home_bench_checklist.md](docs/home_bench_checklist.md) |
| **Phase 2：安全运行时与可观测底座** | 规划中 | 看门狗防死循环、安全按键跳过、SD 结构化日志与 OSD 调试层 |
| **Phase 3：现代化特性 MVP** | 规划中 | XPAN (65:24) 宽画幅、扩展胶片模拟/配方参数表（含解锁 `MONOCHROME+R/Ye/G`）、操控流优化 |

---

## 仓库目录结构

```text
.
├── docs/
│   ├── phase0_f800exr_report.md     # Phase 0 静态体检与 Go/No-Go 裁决
│   ├── phase0_5_deep_analysis.md    # Phase 0.5 内存映射、RTOS API、隐藏入口与功能锚点
│   ├── phase0_6_upgrade_opportunities.md # Phase 0.6 开源对照与 Tier 0~2 潜在升级点
│   ├── modernization_catalog.md     # Phase 0.7 全部 24 项可行现代化升级全景目录与避坑清单
│   └── home_bench_checklist.md      # 真机上台零风险只读检查清单
├── tools/                           # 零外部依赖纯 Python 3.10+ 逆向工具链
│   ├── fuji_inspect.py              # 熵值分段、ARM 密度扫描与关键字普查
│   ├── fuji_unpack.py               # Type-4 校验和验证 + Method-4 LZSS 无损解压器
│   ├── fuji_xref.py                 # ARMv7 MOVW/MOVT 交叉引用与 VMA 基址校准器
│   ├── phase0_deep_scan.py          # 容器结构与双加载器分析脚本
│   ├── phase0_boot_and_lzss.py      # 模块头与校验和公式验证脚本
│   ├── phase05_trace_triggers.py    # 零依赖纯 Python ARMv7 反汇编与调用链追踪器
│   ├── phase05_anchors.py           # 胶片模拟 / XPAN 裁切表 / 镜头模块锚点扫描器
│   ├── phase06_usbcont_and_upgrades.py # usbcont 113 项命令表与胶片模拟枚举分析器
│   ├── phase06_deep_features.py     # XPAN 维度表 / 录像参数 / Wi-Fi PTP-IP / ISP 寄存器表扫描器
│   └── phase07_full_capability_scan.py # 44 级焦段表 / 微秒快门表 / 状态枚举 / UTF-16 菜单 / PTP 全量扫描器
├── firmware/                        # (gitignored) 本地存放官方 FPUPDATE.DAT
└── work/                            # (gitignored) 本地存放解压后的中间镜像与 JSON
```

---

## 快速复现（纯离线，无需真机）

1. 从富士官网下载 FinePix F800EXR v1.02 官方固件 `FPUPDATE.DAT`（SHA-256: `94e3d4eef0de8c04ebbfad408704e50c351b3330a90e45b0c6050809fbcd45f9`），放置于 `firmware/f800exr/v1.02/FPUPDATE.DAT`。
2. 运行无损解包与校验（无需安装任何第三方 Python 包）：
   ```bash
   python tools/fuji_unpack.py
   ```
3. 运行 ARMv7 `MOVW/MOVT` 交叉引用与隐藏入口反汇编追踪：
   ```bash
   python tools/fuji_xref.py
   python tools/phase05_trace_triggers.py
   python tools/phase05_anchors.py
   ```

---

## 致谢与参考

- [FujiHack](https://fujihack.org/) — 富士自研 RTOS、`AUTO_ACT.SCR` 与 USB/PTP 逆向社区先驱
- [open-camera-firmware](https://github.com/iampaulc/open-camera-firmware) — Fujifilm Method-4 LZSS 格式参考
- Canon CHDK / Magic Lantern — SD 外挂安全架构与可回退工程思想标杆
