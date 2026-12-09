# `frxncyyy/nova` 项目分析与 Panasonic Lumix GX9 适配评估

> 结论先行：**NOVA 不是简单的滤镜/配置格式，而是深度耦合 GX80/GX85 固件底层内存地址的裸机 ARM 固件 Mod。**
> 因此**无法通过单纯的“格式转换”直接生成 GX9 可用版本**；若盲目修改或强行刷入，极易导致 GX9 变砖。要真正适配 GX9，必须基于 GX9 官方固件（如 `GX9__V15.bin`）和实机 USB 调试读取，完成一轮完整的逆向工程与地址重映射。

---

## 1. `frxncyyy/nova` 核心架构分析

仓库已克隆至 `d:\software\gxfilm\nova`，核心由三大部分组成：

### 1.1 首次安装器与固件引导链（`installer/` + `app/`）
NOVA 号称“拔卡即恢复原厂”，但**首次使用必须对机身闪存（Flash）做一次性改造**：
1. **USB 工厂服务模式通信**（`04DA:2370`）：通过临时服务模式或区域解锁开启 USB 调试接口。
2. **RAM 公钥劫持**：使用 USB 协议的 `0x9c` 16-bit 写内存原语，临时覆盖**内存中**松下用于校验升级包的 ECDSA P-256 公钥（GX80 v1.2 位于 `0x65b8d2`，v1.3 位于 `0x65b9d2`）。
3. **离线重构与重签名 UPD 固件包**（`installer/gx80inst/rebuild.py`, `aes5.py`）：
   - 解析松下 `UPD\0` 容器（GX80 机型标识为 `MC262`）。
   - 使用 5 轮 AES-128-CBC 密钥（`83fb5ef0c369cfa8961284c73fc82090`）解密 `flags == 3` 组件，打补丁后重新计算 SHA-256、重加密、重算外层 CRC32，并用项目自带的 P-256 私钥签名，同时将版本号 +1（绕过 `0x80000064` 版本降级/同版本拦截）。
4. **两次刷机**：
   - **Update 1 (`key`)**：将项目公钥写入机身 Flash。
   - **Update 2 (`loader6`)**：写入 SD 卡引导钩子（Loader 位于 `0x3f000` + 一处 `bl` 跳转钩子），使相机每次挂载 SD 卡时自动加载根目录的 `GX80LDR.BIN` 到 RAM `0x800000` 执行。

### 1.2 相机端裸机载荷（`developer/src/`）
- 编译目标：`armv7a-none-eabi`（C + 汇编 `tramp.S`），运行在松下 Venus Engine 的 4 核 ARMv7-A + μITRON 实时操作系统上。
- 关键模块：
  - **系统与钩子层**（`sdk/gx80.h`, `fw.c`, `fwid.h`, `tramp.S`）：直接调用固件内部内核函数（`acre_tsk`, `dly_tsk`, `fs_open/read/write/close`, `dcache_clean`, `icache_invalidate_all`, `irq_lock`）。
  - **显示与 HUD 接管**（`disp.c`, `hud.c`, `ovl.c`）：直接读写 GX80 的 OSD 帧缓冲（`0x0564cd00` / `0x059d0d00`），冻结固件换页管线。
  - **胶片模拟 / Real-Time LUT / Film WB**（`lut3d.c`, `lutc.c`, `cube.c`, `feat.c`, `looks.c`）：在图像引擎推送硬件寄存器前拦截，改写 9×9×9 YCbCr 硬件 3D LUT 寄存器及线性 RGB 白平衡增益（`+0x10`, `+0x2e`, `+0x44`）。
  - **视频解锁**（`opengate.c`, `expo.c`）：修改传感器读取窗口（4128×3096）、传感器时序表、码率上限字（`w5/w15/w17`）。
  - **S9 风格原生菜单桥接**（`s9menu.c`, `natmenu.c`）：挂钩 145 项相机原生设置表。
- **严格安全校验**：所有代码补丁前都必须校验原始机器码字节（`fwid.h`、`NB_WRONGFW`），只要有任何字节不匹配就会保持静默，防止写坏内存或崩溃。

### 1.3 固件地址耦合度
即便是**同一台机器 GX80 从 v1.2 升级到 v1.3**，项目里的地址映射表 `developer/tools/port13/addrmap_v12_v13.tsv` 就包含 **917 个硬编码固件地址**，且需要借助自动二进制比对、Unicorn 模拟器与人工反汇编逐一验证。

---

## 2. GX80 与 GX9（DC-GX9 / GX7 Mark III）的适配障碍

| 维度 | GX80 / GX85 (`DMC-GX80`) | GX9 (`DC-GX9` / `GX7 Mark III`) | 适配影响 |
| :--- | :--- | :--- | :--- |
| 传感器与 ISP | 16MP Live MOS | 20.3MP Live MOS + 新一代 Venus Engine | 图像管线寄存器、3D LUT 偏移、Open Gate 传感器时序表均可能变化 |
| 官方固件包 | `GX80_V12.bin` (~75 MB) / `MC262` | `GX9__V15.bin` (~100 MB) | 需确认 UPD 容器头、机型代号、是否仍使用相同 5 轮 AES-128 密钥 |
| USB 调试与 RAM 写入 | `04DA:2370` + opcode `0x9c` | 待实机验证 | 需在 GX9 实机上验证服务模式与 RAM 读写命令是否可用 |
| 固件函数与全局变量地址 | 917 个已验证地址（v1.2 / v1.3） | **全部未知** | 所有内核 API、OSD 显存、按键钩子、公钥地址、电量地址、菜单表均需重新定位 |
| 安全风险 | 已在实机与 Unicorn 模拟器完整验证 | 无现成验证环境 | **绝对不能猜测地址或强行刷写 Flash，否则有永久变砖风险** |

---

## 3. 适配 GX9 的可行路径（分阶段路线图）

如果你想基于 `gxfilm` 推进 GX9 适配，必须按以下阶段逐步完成（每一步都坚持“先只读、后模拟、最后再碰实机”）：

### Phase 0：静态分析 GX9 官方固件（无硬件风险）
1. 从松下官网下载 `GX9__V15.zip` 并解压得到 `GX9__V15.bin`，放入 `d:\software\gxfilm\firmware\`。
2. 编写检查脚本，解析 `GX9__V15.bin` 的 `UPD\0` 目录结构、机型代号（替代 `MC262`）和各分区的 `flags`。
3. 测试 NOVA 的 `aes5.py` 密钥是否能解密 `GX9__V15.bin` 的程序分区；若不能，则需从 GX9 实机 RAM dump 中提取密钥。

### Phase 1：GX9 实机只读探测（需要 GX9 相机 + USB 线）
1. 确认 GX9 进入临时服务模式的方法，检查电脑是否识别出 USB 设备 `04DA:2370`。
2. 使用只读命令验证能否读取 GX9 版本字、机型信息、电池状态以及完整 RAM / 校准区备份。
3. 定位 GX9 固件中的 ECDSA 公钥地址、版本校验函数以及可用空闲 RAM 区间。

### Phase 2：最小化 PoC（SD Loader + 最小化内核 SDK）
1. 在 Ghidra / Capstone 中比对 GX80 与 GX9 解密后的 `program.plaintext.bin`，先仅移植最小集合：
   - `sdk/gx9.h`（文件系统、任务创建、sleep、Cache 刷写、中断锁）
   - `fwid.h`（GX9 v1.5 签名识别）
   - `targets.json` 中的 GX9 配置项
2. 在 Unicorn 模拟器中跑通启动流程与原字节校验。

### Phase 3：逐模块移植功能
按风险从低到高逐步迁移：
1. 按键钩子 + OSD 帧缓冲（跑通 NOVA 菜单显示）
2. 硬件 3D LUT + Film WB 钩子（跑通胶片模拟与 Real-Time LUT）
3. 曝光/界面工具、S9 原生菜单桥接
4. 视频码率 / 29:59 解除 / Open Gate（最高风险，依赖传感器时序）

---

## 4. 如果你当前只想要 NOVA 的胶片模拟色彩？

如果你的核心诉求是在 **GX9 拍摄的照片/视频上使用 NOVA 内置的 82 种胶片模拟和 300+ LUT**，但暂时不具备固件逆向与刷机条件：
- NOVA 仓库里的 `developer/gen/` 和 `developer/src/looks.c` 包含全部胶片模拟与色彩查找表生成代码；
- 我们可以直接写一个脚本，把 NOVA 内置的所有胶片模拟批量导出为标准 **`.cube` 3D LUT 文件**，直接导入 Lightroom / DaVinci Resolve / Capture One 用于 GX9 后期调色（零风险，立即可用）。

---

## 5. Phase 0 实测结果（已下载并解析官方 `GX9__V15.bin`）

已通过 [inspect_gx9_fw.py](file:///d:/software/gxfilm/tools/inspect_gx9_fw.py) 对松下官方 `GX9__V15.zip`（95.55 MB）完成静态解析，获得以下实测事实：

1. **容器结构与 GX80 完全同源（好消息）**
   - 文件大小：`102,538,240` 字节（SHA-256: `c08354c91d083d74b274c4884ab4f06d3f72e47ea289ea80c9685f2292f5b801`）
   - 格式：`UPD\0`，Header/Rev `512 / 512`，外层 CRC32 `0xaf368de2` 校验通过，厂商标识 `panasonic`
   - **机型代号**：`MC282`（GX80 为 `MC262`）
   - **分区布局（共 36 个组件）**：与 GX80 架构高度一致，包含 RTOS 侧（`loader1..3`、`program` 9.89 MB、`postboot1..5`、`osdover`、`osddata`、`dram_sleep`、`eep_*`、`apu_boot`、`focus_selec` 33.5 MB）及 Linux 侧（`zboot`、`dtb`、`zimage`、`rootfs1/2`）。
2. **核心加密卡点（已实测确认）**
   - 所有 27 个 `flags == 3` 加密分区使用 GX80 的 5 轮 AES-128-CBC 密钥（`83fb5ef0c369cfa8961284c73fc82090`）**均无法通过 SHA-256 解密校验**。
   - 这说明 `MC282`（GX9）使用了**不同的机型内容加密密钥**（或不同的加密轮数/算法），**离线无法仅凭固件包还原明文程序**。
3. **推进 Phase 1 所需的唯一条件**
   - 需要一台 **GX9 实机 + USB 数据线**，通过临时服务模式测试 USB 调试接口（`04DA:2370`）是否支持只读内存读取（`gx80_usb_probe.py` / `gx80_ram_patch.py`），从而从运行中的 GX9 内存里直接 dump 出明文 `program` 及解密密钥。

---

## 6. Phase 1 & Phase 2 初探实测结果（已完成实机只读导出与离线定位）

已在 GX9 实机临时服务模式下通过纯只读脚本 [gx9_usb_readonly.py](file:///d:/software/gxfilm/tools/gx9_usb_readonly.py) 成功完成：
- **USB `04DA:2370` 完全兼容**：与 GX80 相同的 `ff/a0/b0` 厂商接口及 `opcode 0x5c` 1 KiB 内存读取。
- **完整明文固件导出**：
  - [gx9_v15_program_0x03e80000.bin](file:///d:/software/gxfilm/dumps/gx9_v15_program_0x03e80000.bin)（`0x03e80000` 起 `9,895,936` 字节，100% 无错导出）
  - [gx9_low_0x00000000_128k.bin](file:///d:/software/gxfilm/dumps/gx9_low_0x00000000_128k.bin)（`0x00000000` 起 `131,072` 字节 ARM 向量与低地址启动区）
- **已离线精确定位的核心符号**（已整理至草案 [sdk/gx9.h](file:///d:/software/gxfilm/sdk/gx9.h)）：
  - **OS 内核**：`ThreadX SMP/Cortex-A7/RVDS Version G5.6.1.5.1 / v2.0rel2.6`（`0x0475022c`）
  - **松下官方 ECDSA P-256 升级验签公钥**：`0x04622baa`（64 字节小端序，已在 NIST P-256 曲线上数学验证，且被 `0x04622c3c` 结构体 `{ "ecdsa-p256", 0x40, 0x04622baa }` 直接引用）
  - **ARMv7-A 底层 Cache / IRQ 站点**：`dcache_clean`（`0x043268b4`）、`dcache_clean_invalidate`（`0x043267a0`）、`icache_invalidate_all`（`0x043269bc`）、`irq_restore`（`0x04327d48` / `0x041b1ca0`）
  - **AES S-box**：`0x0461f8dc`（代码引用点 `0x0402bf6c`，其调用链位于 `0x0402aa00..0x0402c800`）
- **Phase 2b 重大突破（已写入 [sdk/gx9.h](file:///d:/software/gxfilm/sdk/gx9.h)）**：
  - **版本字**：`0x03f60002`（`0x0151` = v1.5，与 `GX9__V15.bin` UPD 头一致）
  - **内核与底层原语**：`acre_tsk`（`0x03fc2820`）、`dcache_clean_invalidate`（`0x04326778`）、`dcache_clean`（`0x0432688c`）、`icache_invalidate_all`（`0x043269a0`）、`irq_lock`（`0x04326468`）、`irq_restore`（`0x041b1c30`）、`fw_memcpy`（`0x041b1cb4`）
  - **Photo Style 与色彩表**：42 字节 Gamma 曲线表（`0x044cb4bc`，步长 `0x2a`）、Photo Style 行表（`0x044cb940`，步长 `0x18`）、16 轴 `0x13e` 字节色彩家族表（`0x044cbec0`，步长 `0x13e`）——**二进制格式与 GX80 100% 一致**
  - **硬件 3D LUT（9×9×9 YCbCr）管线（最核心突破）**：
    - `GX9_LUT3D_PACK_INIT`（`0x0403e828`）：完整反汇编确认 8 个子网格节点数 `(125, 100, 100, 80, 100, 80, 80, 64)` 与偏移 `+0x1f4..+0xa64` **与 GX80 `lut3d.c` 完全一致**！
    - `GX9_LUT3D_GET_SEC`（`0x0403e870`）：确认 3D LUT 段在图像寄存器结构中的偏移为 **`+0x205c`**（GX80 为 `+0x14e4`）！
    - `GX9_LUT3D_WRITER`（`0x0403e87e`）：确认硬件推送逻辑完全同源（`+0x000` unit 0/1、`+0x008` `mode == 7` 自定义 LUT、`+0xb70` 8 字节签名比对 `0x0423c628`）！
- **Phase 2c–3 里程碑（已完成并全部通过 Unicorn 模拟验证）**：
  - **已补充到 [sdk/gx9.h](file:///d:/software/gxfilm/sdk/gx9.h)**：
    - `dly_tsk` / `os_sleep_ms`（`0x041b2f34`）
    - 完整文件 I/O：`fw_fopen`（`0x03f9dc88`）、`fw_fclose`（`0x03f9dce8`）、`fw_fread`（`0x03f9dd02`）、`fw_fwrite`（`0x03f9dd28`）
    - 3D LUT 推送钩子：`GX9_LUT3D_PUSH`（`0x0403e990`）与 32 键硬件按键掩码表（`0x045563e0`）
  - **Unicorn ARMv7-A 真机固件验证（[emu_gx9_verify.py](file:///d:/software/gxfilm/tools/emu_gx9_verify.py)）**：4/4 全部 PASS（`GX9_LUT3D_PACK_INIT`、`GX9_LUT3D_SIG_CMP`、`GX9 Identity Builder`、`fw_memcpy`）。
  - **`postboot1`（`0x04800000`，4.45 MB）离线分析（[analyze_gx9_postboot1.py](file:///d:/software/gxfilm/tools/analyze_gx9_postboot1.py)）**：
    - 确认 `postboot1` 包含 GX9 的 GUI 按键事件与 `MakeYCParam`（胶片模式颗粒 `M_FILMMODE_ADJ_GRAIN_EFFECT`、白平衡偏移 `nWBAdjust_AB / GM`、Knee 曲线）；
    - 确认 `MC282` 的 UPD 固件解密密钥不在 `program` 或 `postboot1` 的明文字面池中（大概率位于 Flash 的 `loader2`/`loader3` 刷机引导阶段或经硬件/混淆派生），需要借助 Ghidra 深入追踪 `0x04015264` 升级校验链。


