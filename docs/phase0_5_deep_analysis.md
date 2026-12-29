# Phase 0.5 深度静态分析报告：F800EXR (v1.02 / `t800`)

> 基于零依赖纯 Python ARMv7 反汇编器（`tools/phase05_trace_triggers.py`）与 `MOVW/MOVT` 交叉引用扫描（`tools/fuji_xref.py`、`tools/phase05_anchors.py`）的二进制实证结果。

---

## 一、已校准的精确运行期内存映射（VMA）

| 镜像模块 | 源文件 / Chunk 0 偏移 | 运行期 VMA 基址 | 入口 / 说明 | 校准依据 |
|---|---|---|---|---|
| **Stream 00**（LZSS 解压） | `work/f800exr_v102/stream_00_at_0x140000.bin` | `0x00530400` | 入口 `0x005D24CC` (`PUSH {r4-r6, fp, lr}`) | 入口指令对齐 + 跨段 `BL` 全部精准命中 |
| **Stream 01**（LZSS 解压） | `work/f800exr_v102/stream_01_at_0x260000.bin` | `0x00D927C0` | 入口 `0x00EF6B88` (`PUSH {fp, lr}`) | 11 处 `MOVW/MOVT` 字符串引用全部 0 误差命中 |
| **UI / OSD 模块**（未压缩） | `Chunk 0 @ 0x500048 .. 0x5AFFFF` | `0x01220000` | 头部含分发跳转表 + `0x0162F000` 桩表 | `OSD_DEBUG` / `FILM_SIM` / `STM_LOG` / `KEY_LOG` 四组 `MOVW/MOVT` 同时收敛到 `0x01220000` |
| **Loader A / B**（未压缩） | `Chunk 0 @ 0x080000` / `0x0A0000` | `0x00040000` / `0x000D0000` | 入口 `0x00040020` / `0x000D0020` | `0xAAAAFFFF` 头部定义 |
| **RAM / BSS 全局区** | 运行期 SDRAM | `0x0154xxxx..0x0172xxxx` & `0x423Exxxx` | 全局状态、文件缓冲与任务控制块 | 指令中 `MOVW/MOVT` 访问目标 |

---

## 二、已识别的核心 RTOS / 固件 API 符号表

| VMA 地址 | 推断函数签名 | 实证依据 |
|---|---|---|
| `0x005D39C4` | `uint8_t eeprom_read_byte(uint32_t addr)` | 在 `0x01050C48` 读取 `0xA2`（`mujin`）、在 `0x01169144` 读取 `0xB6`（`TGKAI`）、在 `0x00EC2420` 读取 `0xAB03..0xAB08` |
| `0x005D39E4` | `void eeprom_write_byte(uint32_t addr, uint8_t val)` | 在 `0x00F24470` 回写结果状态字节 |
| `0x00690FA8` | `int fuji_fopen_async(void *cb, const char *path, int mode)` | 同时被 `A:\DCAA\auto_act.scr` (`0x01051A6C`)、`C:\IMFIDX10\T800RS.S3` (`0x00F218FC`)、`A:\FPUPDATE.DAT` (`0x00F20FCC`) 调用 |
| `0x0068FF28` | `int fuji_fstat(int fd, void *stat_buf)` | 在 `0x01051AA0` 获取 `auto_act.scr` 文件大小并检查 `<= 0x100000` (1 MiB) |
| `0x006956C8` | `void *memset(void *dst, int val, size_t n)` | 多处初始化清零（如 `0x01051A28` 清零 `0x010764` 字节缓冲） |
| `0x00695520` | `void *memcpy(void *dst, const void *src, size_t n)` | 在 `0x0104D5D8` 复制 4 字节 USB 参数 |
| `0x00699514` / `0x0069AB40` | `itron_cre_mbx` / `itron_cre_sta_tsk` | 在 `0x0105025C` / `0x010502A4` 创建 `usbcont` 任务（ID 7），在 `0x01050DD0` / `0x01050E18` 创建 `mujin` 任务（ID `0x1B`） |
| `0x012571A0` | `void osd_draw_text(int x, int y, const char *str)` | 在 `0x0124AFF4` 打印 `"OSD DEBUG MODE SCREEN SELECT"` |
| `0x01231D30` | `void osd_draw_text_color(const char *str, int x, int y, int color, int attr)` | 在 `0x00EC229C` / `0x00EC22DC` 打印 `"RawDebug Mode"` / `"EEPROMSetting Mode"` |

---

## 三、隐藏入口与零刷机突破口追踪结论

### 1. 最大突破口：`usbcont` 工厂 USB 命令表（开机即常驻运行）
- **位置**：`main()` (`0x00EF6C1C`) 开机无条件调用 `0x01050238` 启动 **`usbcont`** 任务（Task ID `7`，入口 `0x0104D83C`）。
- **分发机制**：`0x0104D5A8` 读取消息/命令码，处理 `0x1700`、`0x1701`、`0xAC00` 等命令，并在 **`0x0104E880`** 处维护一张 **28+ 个连续工厂 USB 命令处理函数指针表**（函数区间 `0x0104E26C..0x0104E4F4`，每项 24 字节，统一桥接到 `0x00F2xxxx` 服务层，包括 `0x0104E3D4 → 0x00F24420` 的 `T800RS.S3` 下载器）。
- **工程意义**：这是 F800EXR 最有可能实现 **“零刷机、有反馈、只读探测”** 的安全入口。回家连机后优先探测该 USB 接口的描述符与安全只读查询命令，并继续离线逆向 `0x0104E880` 表中哪些命令是纯只读（如读版本/读内存/读 EEPROM）。

### 2. SD 卡自动脚本引擎 `mujin`（`A:\DCAA\auto_act.scr`）
- **实证门控**：`0x01051CD4` 启动后延迟 `1000 ms` → 调用 `0x01050C3C` 读取 **`EEPROM[0xA2]`** → 当且仅当 **`EEPROM[0xA2] == 2`** 时，再延迟 `4000 ms` 后调用 `0x01050FB4` 执行 `A:\DCAA\auto_act.scr`（文件上限 1 MiB）。
- **已知支持命令**（`0x01051D6C` 表）：`wait`、`WAITSET`、`if`、`func`、`LABEL`、`key`、`calc`、`set`、`jump`、`random`、`END`、`tp`、`WT_LOG`、`EXE_M`。

### 3. `A:\TGKAI\tgdata.txt` & `A:\TGKAI\modedata.txt`
- **实证门控**：`0x01169138` 入口直接执行 `if (eeprom_read(0xB6) != 1) return;`，确认属于受 EEPROM 门控的传感器时序/模式调试文件加载器，读入 `0x423EF4B0`（最大 500 KB）与 `0x424E9960`（最大 40 KB）。

### 4. 机内屏幕调试模式（`RawDebug Mode` / `EEPROMSetting Mode` / `OSD DEBUG MODE`）
- `RawDebug Mode` (`0x00EC2280`) 与 `EEPROMSetting Mode` (`0x00EC22C0`) 由全局结构体 `0x00783F84` 偏移 `+0x80`（即 `0x00784004`）控制：`1 = RawDebug`、`3 = EEPROMSetting`。
- `OSD DEBUG MODE` (`0x0124AFB8`) 挂载在 UI 分发表 `0x01230B84`。
- **待深化**：下一轮离线分析需定位写入 `0x00784004`（可能是通过基址寄存器偏移间接写入）和索引 `0x01230B84` 的上游状态机，确认是否存在纯按键触发组合。

---

## 四、三大现代化需求底层锚点评估

### 1. 胶片模拟扩展与隐藏滤镜（可行性：中高）
- **位置**：`ui_500k` 区间 `0x01240420..0x01240560` 与分发代码 `0x0123F4E8..0x0123F638`。
- **重要实证**：字符串表中不仅包含 `PROVIA`、`ASTIA`、`Velvia`、`MONOCHROME`、`SEPIA`，还包含**已实际被代码引用的 `MONOCHROME+R`、`MONOCHROME+Ye`、`MONOCHROME+G`**，以及 **`HARD / MEDIUM HARD / MEDIUM SOFT / SOFT`**、**`SHADOWTONE`**、**`SHARPNESS`**、**`COLOR SPACE (sRGB / AdobeRGB)`**。
- **下一步**：反编译 `0x0123F4E8..0x0123F650`，查明这些选项是仅用于 Exif/回放信息显示，还是有对应的拍摄参数菜单开关与 ISP 色彩矩阵查表。

### 2. XPAN 65:24 超宽画幅（可行性：高 — 推荐首选 MVP）
- **全部 5 处画幅/分辨率维度表已精准锁定**：
  - `stream01 @ 0x00E7E3A8 / 0x00E7E450 / 0x00E7E4EC / 0x00E7E4F8`（`uint32`：`4608×3456` / `4608×3072` / `4608×2592` / `3264×1840`）
  - `stream01 @ 0x00F9F218 / 0x00F9F250 / 0x00F9F288`（`uint16`，步长 `0x38`）
  - `stream01 @ 0x00F9F73C / 0x00F9F774 / 0x00F9F7AC`（`uint16`，步长 `0x38`）
  - `stream01 @ 0x010557CC / 0x01055808 / 0x01055844`（`uint16`，步长 `0x3C`）
  - `ui_500k  @ 0x0122F798 / 0x0122F7F8 / 0x0122F858`（`uint16`，步长 `0x60`）
- **XPAN 精确像素建议**：以满宽 `4608` 计算 `4608 × 24 / 65 = 1701.4`，对齐 16 像素 JPEG MCU 边界即 **`4608 × 1696`**（比例 `2.717:1`，与标准 65:24 `2.708:1` 误差仅 0.3%），配合 OSD 遮幅即可实现零延迟原生 XPAN 体验。

### 3. 机内 APO / 横向色差校正（可行性：低~中低）
- `stream00` 中发现的 `lensdc` / `LENSDC` (`0x006CA94C` / `0x006D72E4`) 实为 iTRON 镜头控制任务，而非显式命名的色差算法模块；全固件未见 `chromatic` / `aberration` / `LMO` 等明文开关。
- 是否存在未命名的硬件 ISP 畸变/色差 LUT（例如在 `0x600000..0x6BFFFF` 的 `0xF0xxxxxx` 寄存器配置表中）仍待进一步核查；纯 ARM 软件后处理 16MP 消紫边不具备实用实时性。
