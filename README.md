# DseLoader 实现文档

DseLoader 是一个 Windows x64 控制台工具：通过内置的漏洞驱动 `ufudev64.sys` 获取内核内存读写能力，定位并临时替换内核 DSE（Driver Signature Enforcement，驱动签名强制）回调以关闭签名校验，从而加载指定的目标驱动，加载完成后恢复原始 DSE 回调并清理临时驱动。

> 仅用于 Windows 内核安全研究与授权环境学习，请勿用于非法用途。

## 目录

- [实现原理](#实现原理)
- [项目结构](#项目结构)
- [构建方式](#构建方式)
- [使用方法](#使用方法)
- [执行流程](#执行流程)
- [关键实现](#关键实现)
- [注意事项与已知限制](#注意事项与已知限制)

## 实现原理

整体思路：

1. 将内置的漏洞驱动 `ufudev64.sys` 写入临时目录，通过 `sc create` / `sc start` 安装并启动为内核服务。
2. 打开设备 `\\.\UFU`，通过其 IOCTL 获得内核虚拟地址的任意读写能力。
3. 通过 `K32EnumDeviceDrivers` 获取内核基址和 `ntoskrnl.exe` 路径，解析 PE 文件的 CodeView 调试目录得到 PDB 名称与 GUID+Age。
4. 优先读取本地 PDB 缓存，否则从微软官方符号服务器 `https://msdl.microsoft.com/download/symbols/` 下载，使用 DbgHelp 解析 `SeCiCallbacks` 与 `ZwFlushInstructionCache` 的符号偏移。
5. 计算 `SeCiCallbacks + 0x20` 处的签名校验回调地址，将其替换为 `ZwFlushInstructionCache`（该函数作为“永远通过”的安全占位回调），并回读校验写入结果，完成 DSE 临时禁用。
6. 通过 `sc create` / `sc start` 加载控制台传入的目标驱动。
7. 清理阶段将原始回调写回 `SeCiCallbacks + 0x20` 恢复 DSE，关闭设备，停止并删除漏洞驱动服务，删除临时 `.sys` 文件。

## 项目结构

```text
DseLoader.sln                 解决方案
DseLoader/
├── Main.cpp                  程序入口与整体流程
├── DseTool.hpp               内核信息获取、PDB 符号解析、DSE 禁用/恢复
├── Driver/
│   ├── DriverCall.hpp        UFU 设备 IOCTL 封装（虚拟地址/物理地址读写）
│   └── ufudev.hpp            内置的 ufudev64.sys 字节数组
├── DseLoader.vcxproj         工程配置（x64）
└── DseLoader.vcxproj.filters
```

## 构建方式

- 环境：Visual Studio（工程使用 `v145` 工具集，Windows 10/11 SDK），C++17。
- 打开 `DseLoader.sln`，选择 `Release | x64` 生成，产物为 `x64\Release\DseLoader64.exe`。
- Release 使用静态 CRT（`MultiThreaded`），并额外链接 `libucrt.lib`；Debug 使用 `MultiThreadedDebug`，由调试版 UCRT 自动链接，不能再手动指定 `libucrt.lib`，否则会出现 `_isctype` 等符号重复定义错误（LNK2005）。
- 依赖库：`advapi32.lib`、`shlwapi.lib`、`dbghelp.lib`、`urlmon.lib`、`psapi.lib`、`ntdll.lib`（外加系统默认库 `shell32.lib`、`ole32.lib` 等）。

## 使用方法

以管理员权限在控制台运行：

```bat
DseLoader64.exe <目标驱动路径>
```

示例：

```bat
x64\Release\DseLoader64.exe C:\path\to\CC_Driver.sys
```

返回值：`0` 表示成功，`1` 表示失败（具体失败原因会以 `[-]` 打印在控制台）。

## 执行流程

1. **参数与权限检查**：校验驱动路径参数、`IsUserAnAdmin()` 管理员权限。
2. **写出内置漏洞驱动**：将 `Ufudev64Sys` 字节数组写到 `%TEMP%\<PID><TickCount64>.sys`。
3. **安装并启动漏洞驱动**：生成随机服务名，执行：
   ```bat
   sc create <dseSvc> type= kernel binPath= "\??\<temp>.sys"
   sc start <dseSvc>
   ```
4. **打开设备**：`CreateFileA("\\\\.\\UFU", ...)`，最多重试 3 次、每次间隔 500ms。
5. **禁用 DSE**：
   - 获取内核基址与 `ntoskrnl.exe` 路径；
   - 解析/下载 PDB 并得到 `SeCiCallbacks`、`ZwFlushInstructionCache` 偏移；
   - 读取 `SeCiCallbacks + 0x20` 当前回调，写入 `ZwFlushInstructionCache` 地址并回读验证。
6. **加载目标驱动**：生成随机服务名，执行：
   ```bat
   sc create <drvSvc> type= kernel binPath= "\??\<目标驱动路径>"
   sc start <drvSvc>
   sc delete <drvSvc>
   ```
   驱动保持运行；服务项在驱动停止或重启后自动消失。
7. **清理**：
   - 恢复 `SeCiCallbacks + 0x20` 原始回调；
   - 关闭 UFU 设备句柄；
   - `sc stop` / `sc delete` 漏洞驱动服务；
   - 删除临时 `.sys` 文件。

运行输出示例：

```text
[*] 目标驱动: C:\Users\21126\Desktop\看雪帖子\x64\Release\CC_Driver.sys
[*] 写出内置驱动: C:\Users\21126\AppData\Local\Temp\47C43A4367.sys
[*] 安装漏洞驱动服务: d47C43A4367
> sc create d47C43A4367 type= kernel binPath= "\??\C:\Users\21126\AppData\Local\Temp\47C43A4367.sys"
> sc start d47C43A4367
[+] 漏洞驱动已启动
[+] UFU 设备已打开
[*] 禁用 DSE
[+] 内核基址: 0xFFFFF805B7C00000
[*] 从微软符号服务器下载 PDB
[+] SeCiCallbacks: 0xF051A0 ZwFlushInstructionCache: 0x6B7390
[+] DSE 已禁用
[*] 安装目标驱动服务: r47C43A51BF
> sc create r47C43A51BF type= kernel binPath= "\??\C:\Users\21126\Desktop\看雪帖子\x64\Release\CC_Driver.sys"
> sc start r47C43A51BF
> sc delete r47C43A51BF
[+] 目标驱动已启动
[*] 恢复 DSE
[+] DSE 已恢复
> sc stop d47C43A4367
> sc delete d47C43A4367
[+] 完成
```

## 关键实现

### 1. UFU 设备读写接口（DriverCall.hpp）

`ufudev64.sys` 暴露设备 `\Device\UFU`（用户态路径 `\\.\UFU`），通过 `DeviceIoControl` 提供以下 IOCTL：

| IOCTL | 功能 | 请求/响应布局 |
| --- | --- | --- |
| `0x8010204E` | 读内核虚拟地址 | 请求 `buf+8=VA, buf+0x10=len`，返回数据至输出缓冲区 |
| `0x80102051` | 写内核虚拟地址 | 请求 `buf+0=VA, buf+0x10=len, buf+0x14=data` |
| `0x80102048` | VA → PA | 请求 `buf+8=VA`，返回 `buf+0=PA` |
| `0x80102062` | 读物理内存 | 请求 `buf+8=phys32, buf+0x10=len` |
| `0x80102069` | 写物理内存 | 请求 `buf+0=phys32, buf+8=data`，固定 0x1024 字节 |

`CorRead64` / `CorWrite64` 封装了 8 字节的内核虚拟地址读写，供 DSE 回调读取、写入和校验使用。

### 2. 内核基址与 PDB 信息（DseTool.hpp）

- 通过 `K32EnumDeviceDrivers` 获取第一个驱动项作为内核基址，`K32GetDeviceDriverFileNameW` 获取内核文件路径，并处理 `\SystemRoot\`、`\??\` 前缀。
- `GetPdbInfo` 解析 PE 的调试目录（`IMAGE_DIRECTORY_ENTRY_DEBUG`）中的 CodeView 记录（`CV_INFO_PDB70`，签名 `RSDS`），生成大写的 `GUID+Age` 字符串作为符号服务器 Key。
- PDB 缓存路径：`%TEMP%\dbg\sym\<pdb名>\<GUID+Age>\<pdb名>`。
- `CalcOffsets` 使用 DbgHelp 的 `SymInitializeW`、`SymLoadModuleExW`（基址 `0x140000000`）、`SymFromNameW` 解析 `SeCiCallbacks` 与 `ZwFlushInstructionCache`，偏移为 `Address - 0x140000000`。

### 3. DSE 禁用与恢复（DseTool.hpp）

- 目标地址：`内核基址 + SeCiCallbacks偏移 + 0x20`
- 安全回调：`内核基址 + ZwFlushInstructionCache偏移`
- `DisableDSE`：读取目标处原回调指针，检查其位于内核地址范围（`>= 0xFFFFF80000000000`）后写入安全回调，`Sleep(50)` 后回读校验；失败则写回原值。
- `RestoreDSE`：把保存的原始回调写回，并经过两次延迟回读确认恢复成功。

### 4. 驱动安装与清理（Main.cpp）

- 漏洞驱动与目标驱动均通过 `system()` 调用 `sc` 命令创建、启动、删除服务，`type= kernel`，`binPath` 使用 `\??\` 前缀的绝对路径。
- 所有生成的文件（内置驱动临时副本、下载的 PDB 符号）均存放在系统临时目录。
- 服务名与临时文件名由进程 PID 和 `GetTickCount64()` 组合生成，避免残留冲突。
- 通过 `BOOL` 状态标记记录服务创建/启动状态，保证失败时能按顺序回滚：恢复 DSE → 关闭设备 → 停止/删除漏洞驱动服务 → 删除临时文件。

## 注意事项与已知限制

- 仅支持 x64 Windows；需要管理员权限。
- 首次运行需要联网从微软符号服务器下载内核 PDB，之后会复用 `%TEMP%\dbg\sym` 下的本地缓存。
- 符号偏移有 `<= 0xFFFFFF` 的合法性检查，个别内核版本若布局变化可能导致失败。
- `DisableDSE` 在检测到目标回调已经等于 `ZwFlushInstructionCache` 时，需要 `DseOrigCallback != 0` 才视为成功；如果是上次异常退出导致的已禁用状态，本次无法得知原始回调，会返回失败。
- 目标驱动的服务在驱动仍运行时被 `sc delete`，会进入“标记删除”状态，待驱动停止或重启后服务项才彻底移除。
- `sc start` 目标驱动的结果目前未做严格判断（驱动若自行返回非成功状态码仍会继续执行）；加载是否真正成功需结合实际驱动行为确认。
