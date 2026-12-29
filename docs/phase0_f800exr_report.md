# Phase 0 静态固件体检与 Go/No-Go 裁决报告：Fujifilm FinePix F800EXR (v1.02)

> 日期：2026-12-29  
> 分析对象：官方 `FPUPDATE.DAT`（Ver. 1.02，78,513,224 字节 / 74.88 MiB）  
> SHA-256：`94e3d4eef0de8c04ebbfad408704e50c351b3330a90e45b0c6050809fbcd45f9`  
> 分析方式：100% 离线静态分析（零硬件接触、零变砖风险）

---

## 一、最终 Go/No-Go 裁决

### 结论：**CONDITIONAL NO-GO（有条件暂缓上真机 / 禁止直刷 Flash）**

- **静态逆向友好度：极高（PASS）**——官方固件已 100% 完整解包，3 组校验和公式全部精确破解，无非对称签名，6.67 MiB 主 RTOS 已完整解压为明文 ARM32 机器码，内置大量调试接口与符号字符串。
- **“纯 SD 卡外挂 + 零风险回退”红线匹配度：不满足原生 L0 条件（FAIL）**——全固件中**不存在**类似富士 EXR II（FujiMod）的 `FFBOOT.BIN`/`FFSYS.BIN` 或佳能 CHDK 的 `DISKBOOT.BIN` 原生 SD 卡二进制启动入口；更重要的是，**`A:\FPUPDATE.DAT` 的读取逻辑位于压缩主系统（Stream 01）内部，而非底层只读 Bootloader 中**——这意味着一旦刷坏主系统导致无法正常开机，常规 `DISP/BACK + 开机` 刷机救砖通道很可能同时失效。

---

## 二、固件容器与校验和（100% 实证还原）

官方 `FPUPDATE.DAT` 为 Fujifilm **Type 4** 格式，总长度 `0x04AE0448`（78,513,224 字节），完整由外层头 + 3 个数据块组成：

| 偏移区间（文件内） | 大小 | 编码方式 | 校验和位置与公式 | 验证结果 |
|---|---|---|---|---|
| `0x00000000 .. 0x00000213` | `0x214` (532 B) | 明文头 | 包含 `type=4`、12 个子型号 ID（`00019371`..`00019383`、`00019379`）、版本 `1.02`、Chunk 0 校验和 `0x2cb3240e` | PASS |
| `0x00000214 .. 0x0000023B` | `0x28` (40 B) | `0xFF` 填充 | — | PASS |
| `0x0000023C .. 0x0000025B` | `0x20` (32 B) | 明文描述符 | 3 块偏移/长度/校验和描述符 | PASS |
| `0x0000025C .. 0x04AE027B` | `0x04AE0020` (74.88 MiB) | **全字节 `XOR 0xFF`** | `~sum(decoded_bytes) & 0xFFFFFFFF == 0x2cb3240e` | **OK (`+ = 0xFFFFFFFF`)** |
| `0x04AE027C .. 0x04AE043F` | `0x000001C4` (452 B) | 明文（未取反） | `~sum(raw_bytes) & 0xFFFFFFFF == 0xffffb374`（NAND 块映射/写掩码表） | **OK (`+ = 0xFFFFFFFF`)** |
| `0x04AE0440 .. 0x04AE0447` | `0x00000008` (8 B) | 明文（未取反） | `~sum(raw_bytes) & 0xFFFFFFFF == 0xffffff30`（`0x00013800, 0x00009600`） | **OK (`+ = 0xFFFFFFFF`)** |

---

## 三、完整内部布局与内存映射（修正前期认知）

### 关键事实纠偏
1. **指令集不是 ARMv5t**：解压后的主系统包含 **108,666+ 条 `MOVW` (`0xE30xxxxx`) 与 63,211+ 条 `MOVT` (`0xE34xxxxx`)**，证实底层处理器为 **ARMv6T2 / ARMv7 小端 32 位 ARM**（如 ARM11 / Cortex 系列）。
2. **操作系统与技术栈实证**：**iTRON（uITRON）RTOS** + **Kasago TCP/IP 协议栈**（源码路径 `C:/CVS/t800/connect/net/tcpip/kasago/src/...`，内部开发代号 **`t800`**）+ **Marvell iTRON SDIO Wi-Fi AP 驱动 (`VER.0024`)** + **SQLite 3**。
3. **74.88 MiB 体积构成**：核心代码区仅占前 ~8 MiB，尾部 `0x2080000..0x4AC0000`（超过 30 MiB）为内置全球 GPS 地标/POI 数据库及 UI/字库素材。
4. **RAW 支持现状**：原厂固件已原生支持 `.RAF` / RAW+JPEG，不存在“解锁缺失 RAW”的需求。

### 核心可执行区段映射表（Chunk 0 解码偏移 → 运行期 VMA）

| Chunk 0 偏移 | 压缩格式 | 原始 / 解压大小 | 运行期 VMA 基址 | 入口地址 | 功能定位 |
|---|---|---|---|---|---|
| `0x040000` | 未压缩 | ~7 KB | `0x00000000` | `0x00004000` | 主 IPL（标准 ARM 异常向量表 `LDR PC, [PC, #0x18]`） |
| `0x050000` | 未压缩 | ~2 KB | `0x00010000` | `0x00014000` | 副 IPL / 协处理器向量表 |
| `0x060000` | 未压缩 | ~30 KB | 待定 | 待定 | 底层初始化/硬件驱动段 |
| `0x080000` | 未压缩 (`0xAAAAFFFF`) | `0xD8A0` (54 KB) | `0x00040000` | `0x00040020` | Stage-2 Loader A（含 `syslog Ver 2.3`） |
| `0x0A0000` | 未压缩 (`0xAAAAFFFF`) | `0xD860` (54 KB) | `0x000D0000` | `0x000D0020` | Stage-2 Loader B（备份/重定位加载器，含 `syslog Ver 2.3`） |
| `0x140000` | **Method-4 LZSS** (2KB 窗) | `0x118B2A` → **`0x21DDC0` (2.12 MiB)** | `0x00530400` | `0x005D24CC` | **Stream 00**：核心按键表（80+ `KEY_*`）、拍摄/指南针/状态控制 |
| `0x260000` | **Method-4 LZSS** (2KB 窗) | `0x282A43` → **`0x48B9A0` (4.55 MiB)** | `0x00D927C0` | `0x00EF6B88` | **Stream 01**：主 RTOS、SD/FS、`FPUPDATE.DAT`、`T800RS.S3`、`mujin`/`AUTO_ACT.SCR`、`usbcont`、`RawDebug`/`EEPROMSetting` |
| `0x500000` | 未压缩 | ~640 KB | `0x012xxxxx` | — | UI / `OSD DEBUG MODE` / `KEY_LOG` / `STM Transition Log` / `FILM SIM.` 菜单 |
| `0x5C0000` | 未压缩 | ~220 KB | 待定 | — | `.RAF` / `.MOV` / `CCD-RAW` 编解码与封装模块 |
| `0x600000` | 未压缩 | ~768 KB | 数据表 | — | ISP / SoC 外设寄存器配置表（`0xF000xxxx` / `0xF010xxxx`） |
| `0x6C0000` | 未压缩 | ~1.3 MiB | `0x013E05xx..0x0155xxxx` | — | Marvell SDIO Wi-Fi 驱动 + Kasago TCP/IP + SQLite 3 (`0x80AE24`) |

---

## 四、四项 Go/No-Go 门禁逐项审查

### Gate 1：架构与解包完整性 — **PASS**
- 已用自研脚本 [fuji_unpack.py](file:///c:/cursor projects/cameras/tools/fuji_unpack.py) 实现 100% 无损解包与 Method-4 LZSS 解压，所有段基址和入口点已拿到，可直接导入 Ghidra (`ARM:LE:32:v7`) 反编译。

### Gate 2：原生零刷机 SD 卡外挂入口（L0） — **FAIL**
- 全固件（Chunk 0 未压缩区 + Stream 00 + Stream 01）中 `FFBOOT`、`FFSYS`、`FFINIT`、`FM_EXR`、`DISKBOOT`、`AUTOEXEC` 命中数全部为 **0**。
- 全固件枚举出的全部盘符路径（`A:\` = SD 卡，`C:\` = 机内存储/调试路径）仅包括：
  - `A:\FPUPDATE.DAT`（官方固件刷机包）
  - `A:\DCAA\auto_act.scr`（`mujin` 任务脚本：支持 `wait`/`WAITSET`/`if`/`func`/`LABEL`/`key`/`calc`/`set`/`jump`/`random`/`END`/`tp`/`WT_LOG`/`EXE_M`，但受 EEPROM 标志门控，且非原生 ARM 代码加载器）
  - `A:\TGKAI\modedata.txt` / `A:\TGKAI\tgdata.txt`（传感器时序/模式调试配置文件）
  - `A:\WLAN_LOG.TXT`、`A:\FFDB\FFDB.DAT`、`A:\FGPS`、`A:\SETUP\`、`A:\DSAM\`、`A:\MAP\`、`C:\IMFIDX10\T800RS.S3`、`C:\ECOMPASS\DEBUG1.log`、`C:\ECOMPASS\DEBUG2.log`

### Gate 3：USB 诊断与硬救砖/回退安全网 — **HIGH RISK（未闭环）**
- 未检出 `ff80` 诊断协议字符串；存在 `usbcont` 任务与 `C:\IMFIDX10\T800RS.S3`（Motorola S3 工厂固件/调试记录路径）。
- **最关键的风险发现**：底层 Bootloader 区域（`0x040000..0x0E0000`）中**既无 ASCII 也无 UTF-16LE 的 `FPUPDATE.DAT` 或 SD 盘符路径**；`A:\FPUPDATE.DAT` 是在压缩主系统 **Stream 01** 内打开的。
- **工程推论**：一旦通过修改 `FPUPDATE.DAT` 刷坏主系统导致开机崩溃，无法依赖常规“SD 卡放官方 `FPUPDATE.DAT` + 按 `DISP/BACK` 开机”回退，除非提前验证 SoC 硬件 Boot ROM USB 救砖通道（或具备拆机读/写 NAND 能力）。

### Gate 4：可观测性与现代化改造靶点 — **PASS（高价值隐藏资产）**
固件中直接发现了极佳的可观测与改造基础：
- **机内原生调试界面**：
  - `RawDebug Mode`（`address` / `value` / `write OK key`，Stream 01 `VMA 0x00EC334C`）
  - `EEPROMSetting Mode`（Stream 01 `VMA 0x00EC335C`）
  - `WBManualSetting Mode`（Stream 01 `VMA 0x00EC32E4`）
  - `OSD DEBUG MODE SCREEN SELECT`（Chunk 0 `0x52D638`）
  - `STM Transition Log`、`KEY_LOG`、`TASK_No`、`API_INFO`、`Script Version`（Chunk 0 `0x511F08..0x511F80`）
- **日志通道**：`WT_LOG`（SD 卡日志）、`A:\WLAN_LOG.TXT`、`C:\ECOMPASS\DEBUG1.log`、`syslog Ver 2.3`。
- **胶片模拟隐藏彩蛋**：`0x5204A8` 处的 `FILM SIM.` 菜单字符串表中包含 `PROVIA`、`ASTIA`、`Velvia`、`MONOCHROME`、**`MONOCHROME+R`、`MONOCHROME+Ye`、`MONOCHROME+G`**、`SEPIA`——原厂公开规格中未开放的黑白三色滤镜在机内已预留条目，极具低成本解锁价值。

---

## 五、下一步决策选项（两条可行路线）

### 路线 A：继续深挖 F800EXR（保持零刷机，进入 Phase 0.5 静态入口逆向）
**在彻底不碰真机 Flash 的前提下，仅花 1~2 天做定向静态逆向**：
1. 在已解压的 `stream_01` 与 `0x500000` 中，通过 `MOVW`/`MOVT` 交叉引用追踪：
   - **`RawDebug Mode` / `EEPROMSetting Mode` / `OSD DEBUG MODE` 的触发条件**（是否存在纯按键组合或无需刷机的隐藏工程入口？如果能直接用按键打开 `EEPROMSetting Mode` 或 `RawDebug Mode`，就能零刷机激活 `AUTO_ACT.SCR` 并验证内存读写！）；
   - **`A:\TGKAI\modedata.txt`、`C:\IMFIDX10\T800RS.S3` 和 `usbcont` 的触发条件与安全边界**（能否实现无损 RAM 执行或只读转储）。
2. **门禁**：若发现零刷机工程入口或可靠硬件恢复通道 → 进入 Phase 1 真机只读反馈闭环；若两者均无法无损触发 → 果断止损，不硬刷。

### 路线 B：立即切换至原生满足 L0“纯 SD 卡外挂”的机身（保留全部工具链资产）
- 本次建立的 Type 4~8 解包 + Method-4 LZSS 工具链可直接复用。
- 若希望直接以 **L0（不碰机内 Flash、拔卡即 100% 回退）** 起步：
  - **富士系内**：切换到 **EXR Processor II 平台（如 X-E2 / X70）**，可直接拉取其官方固件验证 `FFBOOT.BIN` / `FFSYS.BIN` SD 双启动机制，且 APS-C 机身现代化改造实用价值远高于 F800EXR。
  - **跨品牌标杆**：若以“快速建立通用 SD 外挂架构规范”为先，可对标佳能 CHDK / Magic Lantern 平台。

---

## 六、本阶段产出物清单

- [.gitignore](file:///c:/cursor projects/cameras/.gitignore) — 隔离大体积官方固件与本地逆向工程文件
- [fuji_inspect.py](file:///c:/cursor projects/cameras/tools/fuji_inspect.py) — 固件熵值分段、ARM 密度扫描与关键字普查工具
- [phase0_deep_scan.py](file:///c:/cursor projects/cameras/tools/phase0_deep_scan.py) — 容器头/校验和/双加载器/盘符分析脚本
- [phase0_boot_and_lzss.py](file:///c:/cursor projects/cameras/tools/phase0_boot_and_lzss.py) — 模块头与校验和验证脚本
- [fuji_unpack.py](file:///c:/cursor projects/cameras/tools/fuji_unpack.py) — F800EXR 完整校验、Method-4 LZSS 解压与 Go/No-Go 审计工具（输出解压镜像至本地 `work/f800exr_v102/`）
