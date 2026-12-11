# GXFilm — Panasonic Lumix DC-GX9 (v1.5) NOVA Film Simulation Port (Volatile RAM-Only)

> **[中文](#中文) · [English](#english)**

**将 NOVA 胶片模拟、实时 3D LUT、硬件 ISP 调色与有机胶片颗粒移植到 Panasonic Lumix DC-GX9（MC282，v1.5 / `0x0151`）—— 纯 RAM 动态注入、零刷机、断电即恢复原厂。**  
*Porting NOVA film simulations, Real-Time 3D LUTs, hardware ISP grading, and organic film grain to the Panasonic Lumix DC-GX9 (MC282, v1.5 / `0x0151`) — strictly volatile RAM injection, zero flash/EEPROM writes, 100% stock on power-off.*

---

<a id="中文"></a>
# 中文

本项目旨在将 **GX80/GX85 NOVA 胶片模拟与实时 LUT 体验** 移植/复刻到 **Panasonic Lumix DC-GX9（MC282，固件 v1.5 / `0x0151`）**。

> **核心路线：纯 RAM 动态注入（Zero Flash / Zero EEPROM Writes）**  
> 本项目**不刷写任何固件分区、不修改 NAND Flash、不改写 EEPROM**。全部载荷通过 USB Service Mode 写入已验证的易失性 RAM 安全空洞（`0x04780000`），**关机或拔电池即 100% 恢复原厂固件**，零变砖风险。当前运行时版本为 **GX9LDR v5.2**。

## 一、复刻 NOVA 进度总览

| 模块 | 状态 | 说明 |
| :--- | :--- | :--- |
| **USB 纯 RAM 注入与冷启动引导** | ✅ 已实机验证 | 渐进式安全阶梯（只读校验 → 2B RAM 探针 → 零代码 OSD 绘图 → 完整加载），带地址写白名单与 SHA-256 校验 |
| **四核 SMP 缓存同步原语** | ✅ 已实机验证 | `DCCMVAC + ICIALLUIS + BPIALLIS + DSB + ISB`，安全动态打补丁 |
| **9×9×9 硬件 3D LUT（Live View + JPEG）** | ✅ 已实机验证 | `0x0403F31E` 单点 hook，`flags = 0x07` 完整启用 **Y + Cb + Cr** 全通道，Live View 与 JPEG 双生效 |
| **SD 卡流式胶片包 + `.cube` 直读** | ✅ 已实现 | 支持 `A:\GX9LUTS.BIN`（10 分类 / 319+ 胶片）及机内零浮点解析标准 Adobe/Resolve `.cube`（`N=2..65`） |
| **硬件 ISP 级联调色（WB / Tone / Chroma）** | ✅ 已实机验证 | `0x0403F042` 挂钩：13-bit 线性 RGB 白平衡、28 段硬件 Tone Curve 预设、4 通道硬件 Chroma 饱和度 |
| **零闪烁 OSD HUD 与 35mm 胶卷架 UI** | ✅ 已实机验证 | `0x047F9E0C`（`eglSwapBuffers` 前置合成），直写非缓存 OSD0/OSD1；支持紧凑卡片 + 680×380 4-Band 零闪烁胶卷架 |
| **构图遮罩（Frame Guides）** | ✅ 已实现 | XPan (65:24) / 2.39:1 / 16:9 / 3:2 / 1:1 / 4:5，零闪烁叠绘 |
| **按键/拨盘接管与原厂菜单静音** | ✅ 已实机验证 | `0x041B5C2C` 选择性吞键 + `0x041B4EE4` 菜单静音 + 看门狗/录影静默窗口保护 |
| **G9 级 S/L 6 档有机胶片颗粒引擎** | ✅ 已实现 | Zero-FPU，支持 `S-LO/MD/HI`（3×3 细颗粒）与 `L-LO/MD/HI`（2×2 大颗粒簇），接入 6 处拍照 `is_effect_needed` 入口 + `0x0403B9FA` 混合点并旁路 Soft-Focus 模糊 |
| **只读 NAND 出厂校准分区备份** | ✅ 已实现 | 仅链接只读逻辑读函数 `0x041FFECE`，含 `postboot3` CRC32 自检，备份 10 个校准分区至 `A:\GX9BKUP.BIN` |
| **持久化开机自启（刷机路线）** | ⏸️ 暂不采用 | 本仓库坚持纯 RAM 零刷机路线；持久化/救砖研究可参考社区刷机向项目 |
| **视频 Open Gate / 码率 / 时长解锁** | ⏳ 待规划 | 依赖传感器时序表逆向，暂未实施 |

## 二、当前核心功能（GX9LDR v5.2）

### 1. 纯 RAM 安全注入与冷启动自举（[gx9_ram_poc.py](tools/gx9_ram_poc.py)）
- 通过 Lumix Service Mode USB (`0x9b` / `0x9c`) 通信，内置严格写地址白名单与 **19 项预检指令指纹校验**，**物理杜绝误写 Flash/EEPROM 或高频热路径**。
- 载荷部署于 `0x04780000`（位于实测验证的 `0x04757800..0x047F0000` 纯 `0xFF` 安全空洞内）。
- 在 0 Hz 冷点 `0x041B5CA0` 挂载一次性引导（`gx9_cold_bootstrap`）：首次按下实体键时原子自恢复原指令 `0xF920F7FF`、清零 BSS、拉起后台 uITRON 任务并按序安装各功能钩子。
- 内置 `nova_fs_ok()` 安全门控（录影静默窗口 + SD 卡稳定窗口）与 `GX9BOOT.RUN` 熔断保护。

### 2. 硬件 3D LUT 与实时配方引擎（[gx9_ldr.c](poc/gx9_ldr.c)、[gx9_cube.c](poc/gx9_cube.c)）
- 在 Venus Engine AVIO 推送唯一漏斗 `0x0403F31E`（`bl #0x0403E990`）同步注入 9×9×9 YCbCr 硬件 3D LUT（`flags = 0x07` 完整启用 **Y + Cb + Cr** 全通道、Mode 7 + 8 字节签名 + 双缓冲无锁切换），**Live View 与 JPEG 成图同步生效**。
- 支持流式读取 `A:\GX9LUTS.BIN` 胶片包，以及直接解析 SD 卡上的自定义 `.cube` 文件（`A:\CUSTOM1..8.CUB`，纯定点 Q16/Q14 三线性重采样，零 FPU）。
- 实时配方调节：强度（STR 0..100%）、阴影/对比度（SHD/CON）、饱和度（SAT）、色温（WRM）、色调（TNT）、Tone 曲线、构图遮罩、颗粒档位；支持最多 32 个收藏夹及 **384 个 LUT 各自独立的配方记忆**，持久化至 `A:\GX9CFG.BIN`。

### 3. Still JPEG 有机胶片颗粒引擎（[gx9_grain.c](poc/gx9_grain.c)）
- 挂钩全部 6 处拍照 `is_effect_needed` (`0x040FC72C`) 调用点及机内 RAW 转 JPEG 入口 (`0x041E0B84`)，在 `0x0403B9FA` (`bl #0x0403BAEE`) 接入自研 Zero-FPU 颗粒混合器，并精准旁路 4 处多余的 Soft-Focus 模糊调用（`0x0403B696 / B7B2 / B852 / B9D4`），在不损失画面锐度、不破坏 3D LUT 色彩的前提下输出原生 20MP 胶片颗粒。
- 提供 **S / L 两大颗粒尺寸 × 3 档强度**（`OFF` / `S-LO` / `S-MD` / `S-HI` / `L-LO` / `L-MD` / `L-HI`）并随配置持久化保存。

### 4. 硬件 ISP 级联调色（[gx9_isp.c](poc/gx9_isp.c)）
- 挂钩 `0x0403F042`（AVIO 推送前置），将白平衡/曲线/饱和度直接下沉到 Venus Engine 硬件 ISP 寄存器结构，避免纯 3D LUT 软调色带来的精度损失：
  - **13-bit 线性 RGB 白平衡增益**（`image +0x10 / +0x2e / +0x44`）
  - **28 段硬件 Tone Curve / Gamma**（5 套预设：`STOCK` / `FILM S` / `DEEP` / `MATTE` / `PUNCH` + 阴影脚部微调）
  - **4 通道硬件 Chroma 饱和度**（带指纹防二次叠加）

### 5. 零闪烁 HUD、35mm 胶卷架与构图遮罩（[gx9_shelf.c](poc/gx9_shelf.c)、[gx9_ovl.c](poc/gx9_ovl.c)）
- 挂钩 `0x047F9E0C`（`eglSwapBuffers` 内部，GPU 渲染完成之后、硬件翻页之前），将离屏渲染结果直写非缓存 `OSD0` (`0x19A2C800`) / `OSD1` (`0x19DB0800`)，实现物理零闪烁合成。
- 提供 3 种视觉形态：取景器顶部紧凑胶囊标签（Pill）、560×124 紧凑 HUD 调节卡片、以及 **680×380 4-Band 零闪烁 35mm 胶卷架视图**（每页 2×4 胶卷筒）。
- 支持 6 种实时构图遮罩（`XPan 65:24`、`2.39`、`16:9`、`3:2`、`1:1`、`4:5`）。

### 6. 纯只读出厂校准 / NAND 备份（[gx9_nand_backup.c](poc/gx9_nand_backup.c)）
- 面向未来可能需要刷机研究的用户：仅链接只读逻辑读函数 `0x041FFECE`，**不含任何写/擦除符号**。
- 先对 `postboot3`（`0x40B80000`, 128 KiB）执行 `"LOAD"` 魔数与 CRC32（`0x989B8927`）强制自检，通过后将 10 个机台独有的出厂校准分区（共 1,920 KiB）流式备份至 `A:\GX9BKUP.BIN`。

## 三、DC-GX9 v1.5 (`0x0151`) 核心逆向地址速查

> 仅适用于 **DC-GX9 固件 v1.5（`0x0151`）**，供社区交叉验证参考。

| 符号 / 用途 | 地址 | 原指令 / 说明 |
| :--- | :--- | :--- |
| 机型字符串 / 版本字 | `0x03F1C020` / `0x03F60002` | `"DC-GX9"` / `0x0151` |
| 安全 RAM 空洞（载荷区） | `0x04757800 .. 0x047F0000` | 608 KiB 纯 `0xFF`，`NOVA_BASE = 0x04780000` |
| 一次性冷启动引导点 | `0x041B5CA0` | `0xF920F7FF`（`bl #0x041B4EE4`） |
| 按键打包 / 选择性吞键 | `0x041B5C2C` | `0xFA90F7FF`（`bl #0x041B5150`） |
| 按键分发 / 菜单静音 | `0x041B4EE4` | `0xB085B530` |
| `eglSwapBuffers` OSD 合成点 | `0x047F9E0C` | `0xF85BF044`（`bl #0x0483DEC6`） |
| 非缓存 OSD0 / OSD1 | `0x19A2C800` / `0x19DB0800` | 1280×720 RGBA，stride `5120`（LCD 映射 864×480） |
| 3D LUT 唯一硬件推送点 | `0x0403F31E` | `0xFB37F7FF`（`bl #0x0403E990`，`r0 = r4 + 0x14E4`，`flags=0x07`） |
| 硬件 ISP 级联前置点 | `0x0403F042` | `0xFA6BF001`（`bl #0x0404051C`，`r0 = image base`） |
| Still JPEG 颗粒混合 / 模糊旁路 | `0x0403B9FA` / `0x040FC72C` | worker `0x0403B572` 颗粒混合点 + 6 处 `is_effect_needed` + 4 处 blur 旁路 |
| NAND 逻辑只读接口 | `0x041FFECE` | `gx9_nand_read_logical`（Thumb 调用 `0x041FFECF`） |

## 四、仓库结构

```text
gxfilm/
├── sdk/                     # DC-GX9 v1.5 固件地址、内核原语与结构体定义 (gx9.h)
├── poc/                     # 裸机 ARMv7-A (Zero-FPU) 载荷源码
│   ├── gx9_ldr.c            # GX9LDR v5.2 主运行时、HUD 与配方引擎
│   ├── gx9_tramp.S          # Thumb 跳板与四核 SMP ICIALLUIS 缓存同步
│   ├── gx9_isp.c / .h       # 硬件 13-bit WB / 28 段 Tone Curve / 4 通道 Chroma
│   ├── gx9_cube.c / .h      # 流式 .cube 3D LUT 解析器
│   ├── gx9_shelf.c / .h     # 35mm 胶卷架 4-Band 零闪烁 UI
│   ├── gx9_ovl.c / .h       # 6 种构图遮罩
│   ├── gx9_grain.c / .h     # G9 级 S/L 有机胶片颗粒引擎
│   └── gx9_nand_backup.c    # 纯只读 NAND 出厂校准分区备份工具
├── tools/                   # USB RAM 注入脚本、Unicorn 离线仿真测试、逆向分析与 LUT 打包脚本
│   ├── gx9_ram_poc.py       # 渐进式安全 USB RAM 注入与状态查询工具
│   ├── pack_gx9_luts.py     # 将 .cube 胶片目录打包为 A:\GX9LUTS.BIN
│   └── emu_gx9_*.py         # 基于 Unicorn 的 ARMv7-A 真机固件离线验证脚本
└── GX9_PORTING_ANALYSIS.md  # GX80 → GX9 逆向移植分析记录
```

> 注：本仓库**不包含**任何 Panasonic 官方固件镜像、相机 RAM/EEPROM 转储文件或商业 LUT 版权文件。

## 五、快速使用（USB 纯 RAM 注入）

1. 建议先在**相机机内格式化 SD 卡**（尤其是 64 GB+ 卡，避免 macOS exFAT 格式化引发误报满卡），将打包后的 `GX9LUTS.BIN` 放入根目录（可选放入 `CUSTOM1.CUB`..`CUSTOM8.CUB`）。
2. 相机保持在 **DC-GX9 v1.5**，进入 USB Service Mode 并连接电脑（Windows 需通过 Zadig 为设备配置 WinUSB/libusb 驱动）。
3. 渐进式执行检查与注入：

```bash
# 1. 纯只读检查：校验机型、v1.5 版本、全部 19 项 hook 原指令指纹与安全空洞
python tools/gx9_ram_poc.py --check

# 2. (可选) 2 字节 RAM 写入自检 + OSD 可视化测试
python tools/gx9_ram_poc.py --stage-a
python tools/gx9_ram_poc.py --stage-a-osd

# 3. 写入载荷至 0x04780000，校验 SHA-256 并挂起冷启动引导
python tools/gx9_ram_poc.py --load

# 4. 查看实时运行状态（拔掉 USB 后轻按相机任意键即可激活）
python tools/gx9_ram_poc.py --status
```

关机或拔电池后，RAM 清空，相机自动 100% 恢复原厂状态。

## 六、安全声明与社区致谢

- **免责声明**：本项目仅供学习与技术研究使用。虽然采用纯 RAM 注入且不包含任何 Flash/EEPROM 写操作，但仍请自行评估风险并确认机身固件版本为 **DC-GX9 v1.5 (`0x0151`)**。
- **致谢与社区联动**：
  - 感谢 **NOVA (GX80/GX85)** 原项目提供的 9×9×9 硬件 3D LUT、`.cube` 定点解析与胶片配方架构灵感；
  - 感谢 GX9 社区同行在底层逆向、3D LUT 互证、按键静音与 OSD 显示上的交流与验证：
    - [FuchaZ/gx9-firmware-lab](https://github.com/FuchaZ/gx9-firmware-lab)
    - [angelevil-code/gx9-nova-menu](https://github.com/angelevil-code/gx9-nova-menu)

---

<a id="english"></a>
# English

This project ports the **GX80/GX85 NOVA film simulation and Real-Time LUT experience** to the **Panasonic Lumix DC-GX9 (GX7 Mark III, model MC282, firmware v1.5 / `0x0151`)**.

> **Core Architecture: Volatile RAM-Only Injection (Zero Flash / Zero EEPROM Writes)**  
> This project **never flashes firmware, never touches NAND Flash, and never writes EEPROM**. The entire payload is uploaded via USB Service Mode into a verified volatile RAM slack window (`0x04780000`). **Powering off or pulling the battery restores 100% stock firmware** with zero brick risk. Current runtime: **GX9LDR v5.2**.

## 1. NOVA Porting Progress

| Module | Status | Notes |
| :--- | :--- | :--- |
| **USB RAM-Only Loader & Cold Bootstrap** | ✅ Real-HW Verified | Progressive safety stages (read-only check → 2 B RAM probe → zero-code OSD bar → full load), strict write allowlist & SHA-256 readback |
| **4-Core SMP Cache Sync Primitive** | ✅ Real-HW Verified | `DCCMVAC + ICIALLUIS + BPIALLIS + DSB + ISB` for safe Cortex-A7 SMP live code patching |
| **9×9×9 Hardware 3D LUT (Live View + JPEG)** | ✅ Real-HW Verified | Single hook at `0x0403F31E`, `flags = 0x07` enabling full **Y + Cb + Cr** channels for both Live View and saved JPEGs |
| **Streaming SD Film Pack + Native `.cube` Parser** | ✅ Implemented | Streams `A:\GX9LUTS.BIN` (10 categories / 319+ films) and parses standard Adobe/Resolve `.cube` (`N=2..65`) on-camera with zero FPU |
| **Hardware ISP Cascade (WB / Tone / Chroma)** | ✅ Real-HW Verified | Hook at `0x0403F042`: 13-bit linear RGB WB, 28-segment hardware Tone Curve presets, 4-channel hardware Chroma saturation |
| **Zero-Flicker OSD HUD & 35mm Film Shelf UI** | ✅ Real-HW Verified | `0x047F9E0C` (`eglSwapBuffers` pre-flip), uncached OSD0/OSD1 blits; compact HUD card + 680×380 4-band zero-flicker film canister shelf |
| **Aspect Ratio Frame Guides** | ✅ Implemented | XPan (65:24) / 2.39:1 / 16:9 / 3:2 / 1:1 / 4:5 zero-flicker overlays |
| **Selective Key Swallowing & Menu Mute** | ✅ Real-HW Verified | `0x041B5C2C` selective key/dial filter + `0x041B4EE4` UI mute + heartbeat watchdog & recording quiet-window guard |
| **G9-Class S/L 6-Level Organic Film Grain** | ✅ Implemented | Zero-FPU `S-LO/MD/HI` (3×3 fine) & `L-LO/MD/HI` (2×2 cluster) wired into all 6 `is_effect_needed` sites + `0x0403B9FA` blend hook with Soft-Focus blur bypass |
| **Read-Only NAND Calibration Backup** | ✅ Implemented | Links ONLY `0x041FFECE` (Thumb `0x041FFECF`, zero write symbols), mandatory `postboot3` CRC32 self-test, dumps 10 factory partitions to `A:\GX9BKUP.BIN` |
| **Persistent Cold-Boot Flash Loader** | ⏸️ Out of Scope | This repo stays strictly volatile RAM-only; see community flash-based projects for persistence/recovery |
| **Video Open Gate / Bitrate / Recording Limit** | ⏳ Planned | Requires sensor timing-table RE |

## 2. Current Features (GX9LDR v5.2)

### 1. Guarded Volatile RAM Injection & One-Shot Bootstrap ([gx9_ram_poc.py](tools/gx9_ram_poc.py))
- Uses Panasonic Service Mode USB (`0x9b` / `0x9c`) with a hard-coded RAM write allowlist and **19 preflight opcode-fingerprint checks**, preventing accidental writes to Flash, EEPROM, or hot paths.
- Deploys the payload at `0x04780000` (inside the verified 608 KiB pure-`0xFF` slack window `0x04757800..0x047F0000`).
- Arms a one-shot 0 Hz cold bootstrap at `0x041B5CA0` (`gx9_cold_bootstrap`): on the first physical button press, it atomically restores `0xF920F7FF`, zeroes BSS, spawns the uITRON background task, and installs runtime hooks with SMP I-cache broadcast.
- Includes `nova_fs_ok()` safety gating (recording quiet window + SD settle window) and `GX9BOOT.RUN` boot-fuse protection.

### 2. Hardware 3D LUT & Real-Time Recipe Engine ([gx9_ldr.c](poc/gx9_ldr.c), [gx9_cube.c](poc/gx9_cube.c))
- Hooks the **single hardware 3D LUT push funnel** in Venus Engine at `0x0403F31E` (`bl #0x0403E990`, `r0 = r4 + 0x14E4`) with `flags = 0x07` (full **Y + Cb + Cr**), Mode 7, per-unit 8-byte signature, and lock-free double buffering — grading **both Live View and saved JPEGs** cleanly with zero review corruption.
- Streams `A:\GX9LUTS.BIN` and parses user `.cube` files (`A:\CUSTOM1..8.CUB`, `N=2..65`) directly on-camera via fixed-point Q16/Q14 trilinear resampling into the 8-sublattice 729-node hardware layout.
- Live recipe controls: Strength (`0..100%`), Shadow/Contrast, Saturation, Warmth, Tint, Tone Curve preset, Frame Guide, and Grain level; supports up to 32 Favorites and **independent per-LUT recipe memory for all 384 slots**, persisted to `A:\GX9CFG.BIN`.

### 3. Still JPEG Organic Film Grain Engine ([gx9_grain.c](poc/gx9_grain.c))
- Hooks all 6 capture `is_effect_needed` (`0x040FC72C`) call sites plus playback/in-camera RAW-dev (`0x041E0B84`), intercepts the grain blend call at `0x0403B9FA` (`bl #0x0403BAEE`) inside worker `0x0403B572`, and bypasses 4 redundant Soft-Focus blur calls (`0x0403B696 / B7B2 / B852 / B9D4`) — producing sharp 20 MP organic film grain while preserving full 3D LUT color.
- Supports **Small / Large grain sizes × 3 intensities** (`OFF` / `S-LO` / `S-MD` / `S-HI` / `L-LO` / `L-MD` / `L-HI`), persisted in `A:\GX9CFG.BIN`.

### 4. Hardware ISP Cascade Grading ([gx9_isp.c](poc/gx9_isp.c))
- Hooks `0x0403F042` right before the AVIO push cascade to offload grading directly into Venus Engine hardware ISP registers:
  - **13-bit linear RGB White Balance gains** (`image +0x10 / +0x2e / +0x44`, derived from untouched `+0x4c..+0x52`)
  - **28-segment hardware Tone Curve / Gamma** (5 presets: `STOCK` / `FILM S` / `DEEP` / `MATTE` / `PUNCH` + shadow toe modulation)
  - **4-channel hardware Chroma Saturation** (`+0x804..+0x80a`, with fingerprint anti-compounding)

### 5. Zero-Flicker HUD, 35mm Film Shelf & Frame Guides ([gx9_shelf.c](poc/gx9_shelf.c), [gx9_ovl.c](poc/gx9_ovl.c))
- Hooks `0x047F9E0C` inside `eglSwapBuffers` (after OpenVG finishes rendering, immediately before hardware flip) and blits pre-rendered offscreen buffers into uncached `OSD0` (`0x19A2C800`) and `OSD1` (`0x19DB0800`) + `dsb sy`, achieving zero flicker even on AF half-press.
- Three UI modes: compact viewfinder status pill, 560×124 HUD tuning card, and **680×380 4-band zero-flicker 35mm film canister shelf** (2×4 canisters per page), plus 6 live aspect-ratio frame guides (`XPan 65:24`, `2.39`, `16:9`, `3:2`, `1:1`, `4:5`).

### 6. Strictly Read-Only Factory Calibration / NAND Backup ([gx9_nand_backup.c](poc/gx9_nand_backup.c))
- Links **only** `gx9_nand_read_logical` (`0x041FFECE`, Thumb `0x041FFECF`) with zero write/erase symbols.
- Performs a mandatory `postboot3` (`0x40B80000`, 128 KiB) `"LOAD"` magic + CRC32 (`0x989B8927`) self-test before streaming 10 camera-unique factory calibration partitions (1,920 KiB total) to `A:\GX9BKUP.BIN`.

## 3. Verified DC-GX9 v1.5 (`0x0151`) Address Reference

> Specific to **DC-GX9 firmware v1.5 (`0x0151`)**, shared for community cross-verification.

| Symbol / Purpose | Address | Original Opcode / Notes |
| :--- | :--- | :--- |
| Model string / version word | `0x03F1C020` / `0x03F60002` | `"DC-GX9"` / `0x0151` |
| Safe RAM slack (payload area) | `0x04757800 .. 0x047F0000` | 608 KiB pure `0xFF`, `NOVA_BASE = 0x04780000` |
| One-shot cold bootstrap site | `0x041B5CA0` | `0xF920F7FF` (`bl #0x041B4EE4`) |
| Key pack / selective swallow | `0x041B5C2C` | `0xFA90F7FF` (`bl #0x041B5150`) |
| Key dispatch / UI mute | `0x041B4EE4` | `0xB085B530` |
| `eglSwapBuffers` OSD composite | `0x047F9E0C` | `0xF85BF044` (`bl #0x0483DEC6`) |
| Uncached OSD0 / OSD1 | `0x19A2C800` / `0x19DB0800` | 1280×720 RGBA (`0xRRGGBBAA`), stride `5120` (LCD 864×480) |
| Unified 3D LUT hardware push | `0x0403F31E` | `0xFB37F7FF` (`bl #0x0403E990`, `r0 = r4 + 0x14E4`, `flags=0x07`) |
| Hardware ISP cascade hook | `0x0403F042` | `0xFA6BF001` (`bl #0x0404051C`, `r0 = image base`) |
| Still JPEG grain blend / blur bypass | `0x0403B9FA` / `0x040FC72C` | worker `0x0403B572` blend + 6 `is_effect_needed` + 4 blur bypasses |
| NAND logical read-only API | `0x041FFECE` | `gx9_nand_read_logical` (Thumb call `0x041FFECF`) |

## 4. Quick Start (USB Volatile RAM Injection)

1. Format your SD card **in-camera** (especially 64 GB+ exFAT cards to avoid macOS exFAT quirks) and copy `GX9LUTS.BIN` (and optional `CUSTOM1.CUB`..`CUSTOM8.CUB`) to the SD card root.
2. Put your **DC-GX9 v1.5** into USB Service Mode and connect to PC (on Windows, bind WinUSB/libusb via Zadig).
3. Run the progressive check & load commands:

```bash
# 1. Read-only preflight: verify model, v1.5, all 19 hook fingerprints & 0xFF slack
python tools/gx9_ram_poc.py --check

# 2. (Optional) 2-byte RAM smoke test + zero-code OSD visual bar
python tools/gx9_ram_poc.py --stage-a
python tools/gx9_ram_poc.py --stage-a-osd

# 3. Upload payload to 0x04780000, verify SHA-256, and arm cold bootstrap
python tools/gx9_ram_poc.py --load

# 4. Inspect live runtime state (unplug USB and press any button on camera to activate)
python tools/gx9_ram_poc.py --status
```

Power off or remove the battery at any time to return immediately to 100% stock firmware.

## 5. Disclaimer & Credits

- **Disclaimer**: For educational and research purposes only. Although strictly RAM-only with zero Flash/EEPROM writes, use at your own risk and verify your camera runs **DC-GX9 firmware v1.5 (`0x0151`)**. No Panasonic firmware binaries, RAM/EEPROM dumps, or commercial LUTs are distributed in this repository.
- **Credits & Community**:
  - Upstream **NOVA (GX80/GX85)** for the 9×9×9 hardware 3D LUT, fixed-point `.cube` parser, and film recipe architecture;
  - Fellow GX9 community researchers for cross-verification on 3D LUTs, key muting, and OSD display:
    - [FuchaZ/gx9-firmware-lab](https://github.com/FuchaZ/gx9-firmware-lab)
    - [angelevil-code/gx9-nova-menu](https://github.com/angelevil-code/gx9-nova-menu)
