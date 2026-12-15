# 更新日志（CHANGELOG）

## v1.0.0.1 (2026-12-15)

首个面向嵌入式 Linux SoC（全志 T113/V3s、国芯 GX3201H 等 BusyBox/Buildroot 设备）的可用发布版本，**已通过真机与多 Agent 端到端实测验证**。

### 已验证可用功能（生产就绪）

- **全平台 AI Agent 通用接入**
  - 一套开放标准 `SKILL.md` + `soc-agent-setup` 一键安装器，兼容 **DeepSeek Harness (`dsh`)、VS Code 内置 AI (Copilot)、Hermes Agent** 及 Claude Code / Cursor 等任意支持终端或 MCP 的 Agent；
  - 支持在任意新电脑上直接将 GitHub 仓库地址交给 AI Agent 按 [README.md](README.md) 指引自动完成持久化部署与全局配置（绕开 Windows PowerShell 执行策略限制与虚拟环境 PATH 问题）。
- **Linux SoC 自动 TFTP 上传 / 下载 / 安全原子更新（`soc-tftp` CLI + `soc-tftp-deploy` Skill）**
  - 纯 Python 内置临时 TFTP 服务端（RFC 1350 + `blksize`/`tsize` 协商 + >32MB 块号回绕），自动识别出口局域网网卡 IP、自动分配空闲高端口避免与 `TFTPSvr.exe`/`tftpd64.exe` 冲突，传完自动关闭；同时保留 `--external-tftp-dir` 外部目录模式；
  - 纯 Socket Telnet 客户端（兼容 Python 3.10~3.13+、RFC 854 IAC 协商、彩色提示符过滤、唯一结束符精确采集退出码与防变砖高危命令拦截）；
  - `update` / `rollback` 原子更新闭环：`/tmp` 暂存 → `md5sum` 校验 → `.bak` 自动备份 → 同挂载点原子 `mv -f`（真机实测替换运行中 ELF 进程无 `Text file busy` / `.so` 无 `SIGBUS`）→ 配置文件自动 CRLF 转 LF → `sync` → 可选停启命令；支持 `ssh://` 远程 Linux 编译服务器产物直传。
- **局域网设备扫描（含 MAC 识别）与免手改配置**
  - `soc-tftp scan` 约 1~2 秒高速并发扫描本机局域网内开放 Telnet 的全部在线板卡，自动读取操作系统 ARP 表获取唯一 **MAC 地址**并抓取欢迎 Banner（内置仅扫私网、最大 `/22` 安全护栏）；
  - 支持 `--probe` 智能凭据优先级探测内核与架构、按 MAC 优先识别多台同款板卡 DHCP 换 IP 以及 `--sync-ips` 自动回写 `devices.yaml`；
  - 支持直接传 IPv4 地址（零配置运行）、已有别名通过 `--ip` 临时覆盖以及 `soc-tftp device set/remove`、`--save-as` 编程式维护设备清单，彻底免去手工修改 YAML。

### 暂未完成真机实测的功能（后续版本完善）

- **GDB 闭环调试 MCP（`soc-gdb-mcp` + `soc-gdb-debug` Skill）**
  - 当前已完成核心 GDB/MI2 引擎、`local` / `wsl` / `ssh`（含 `-R` 反向隧道）三后端、板端 `gdbserver` 自动 TFTP 推送逻辑、超时自动中断保护，以及 11 个标准 MCP 工具（`stdio` 与 `streamable-http` 协议握手与本地仿真单测均已通过）；
  - **真机交叉 GDB 闭环调试（含板端 `gdbserver` 实跑断点/单步/变量检查）暂未在目标板完成真机联调验证**，将在后续版本补齐对应芯片工具链 `gdbserver` 后进一步实测与优化。
