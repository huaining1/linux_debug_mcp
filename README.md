# soc-dev-tools — Linux SoC 自动 TFTP 更新 CLI + GDB 闭环调试 MCP

面向嵌入式 Linux SoC（如 **全志 T113 / V3s**、**国芯 GX3201H** 等 Buildroot/BusyBox 设备）的通用 AI Agent 工具链，**一次安装，所有主流 Agent 工具和人工终端通用**：

- **DeepSeek Harness (`dsh`)**
- **VS Code 内置 AI (GitHub Copilot Agent Mode)**
- **Hermes Agent**
- **Claude Code / Cursor / Codex / 任意支持终端或 MCP 的 Agent**

---

## 核心特性

1. **自动 TFTP 下载/上传/原子更新 CLI（`soc-tftp`）+ 开放标准 Skill**
   - **纯 Python 内置临时 TFTP Server**：自动识别连接目标板的本机网卡 IP、自动分配空闲高端口（不与 `TFTPSvr.exe` / `tftpd64.exe` 抢 69 端口）、支持 `blksize` 提速与 >32MB 文件块号回绕；单次任务只暴露单个文件，传完自动关闭。同时支持 `--external-tftp-dir` 外部 TFTP 目录兜底模式。
   - **跨平台纯 Socket Telnet 客户端**：兼容 Python 3.10~3.13+（不依赖废弃 `telnetlib`），支持每台设备独立账号密码、ANSI 转义过滤、唯一结束符精确抓取真实退出码。
   - **安全原子更新（`update` / `rollback`）**：支持可执行程序、`.so` 动态库、配置文件；先传 `/tmp` 暂存 → `md5sum` 校验 → 备份 `.bak` → 目标挂载点原子 `mv -f`（规避 `Text file busy` 与 `.so` 覆写 `SIGBUS`）→ 自动 CRLF 转 LF → `sync` → 可选启停命令。
   - **远程编译机直传**：源文件路径支持 `ssh://user@build-server/abs/path/to/app`，自动通过 `scp` 拉取后经本机临时 TFTP 推给板子。

2. **GDB 闭环调试 MCP Server（`soc-gdb-mcp`）**
   - 标准 **MCP 协议**（默认 `stdio`，可选 `streamable-http`），精简 9 个高内聚工具，适配 DeepSeek / Claude / GPT 等各类底座模型。
   - 基于 **GDB/MI2**（兼容老版本国芯 C-SKY GDB 与新版 Buildroot ARM GDB）。
   - 支持 **`local` / `wsl` / `ssh`（含自动 `-R` 反向隧道）** 三种交叉 GDB 运行后端，完美衔接“Windows 连板子 + WSL2/远程 Linux 编译机”的团队开发环境。
   - 板端缺失 `gdbserver` 时，自动从配置的 `gdbserver_local_path` 通过 TFTP 推送到 `/tmp/gdbserver` 并赋权启动；支持 `launch` / `attach` / `coredump` 三种调试模式。
   - 执行控制（`continue`/`next`/`step`/`finish`）强制带超时自动中断保护，防止目标板死循环卡死 Agent。

---

## 快速开始

### 1. 安装

```powershell
# 在项目目录下使用虚拟环境安装（推荐）
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

安装后获得三个全局命令：`soc-tftp`、`soc-gdb-mcp`、`soc-agent-setup`。

### 2. 配置设备清单 `devices.yaml`

复制模板文件并填入真实板卡 IP、Telnet 账号密码和交叉 GDB 路径：

```powershell
Copy-Item configs\devices.example.yaml devices.yaml
```

> `devices.yaml` 已加入 `.gitignore`，不会误提交密码；也支持 `${ENV_VAR}` 环境变量占位符。

### 3. 免手改配置、局域网扫描与 TFTP 更新（CLI）

```powershell
# 扫描本机局域网网段内所有开放 Telnet 端口的设备 IP 与 MAC 地址（约 1~2 秒）
soc-tftp scan
soc-tftp --json scan --probe   # 可选：用已配置凭据池自动探测每台设备的 uname 和芯片架构
soc-tftp scan --sync-ips       # 可选：自动记录板卡 MAC，并在多台同款板子 DHCP 换 IP 后自动回写 devices.yaml

# 免改配置方式 1：直接传设备 IP（支持无 devices.yaml 零配置运行，也可挂载芯片模板）
soc-tftp --json doctor 192.168.1.105 --profile nationalchip-gx3201h -u root -p yourpass
soc-tftp --json push 192.168.1.105 .\build\myapp /tmp/ -u root -p yourpass

# 免改配置方式 2：板子 DHCP 换了 IP，直接用 --ip 临时覆盖（自动继承原有密码和 GDB 配置）
soc-tftp --json update gx3201h-dev --ip 192.168.1.138 .\build\myapp /usr/bin/myapp

# 免改配置方式 3：命令行一键新增/更新 devices.yaml（或加 --save-as 自动记住）
soc-tftp --json device set gx3201h-dev --ip 192.168.1.138

# 查看设备清单与体检
soc-tftp --json devices
soc-tftp --json doctor t113-dev

# 安全更新板端程序（含 MD5 校验、.bak 备份、原子替换、启停服务）
soc-tftp --json update t113-dev .\build\myapp /usr/bin/myapp `
  --stop-cmd "killall myapp || true" `
  --start-cmd "nohup /usr/bin/myapp >/tmp/myapp.log 2>&1 </dev/null &"

# 直接从远程 Linux 编译服务器拉取并推送到板子
soc-tftp --json update v3s-dev ssh://dev@192.168.10.50/home/dev/out/myapp /usr/bin/myapp

# 从板子拉回日志或 CoreDump（省略本地路径默认保存到当前目录）
soc-tftp --json pull t113-dev /tmp/myapp.log

# 出现问题一键回滚
soc-tftp --json rollback t113-dev /usr/bin/myapp
```

### 4. 一键配置到所有 AI Agent（DeepSeek Harness / VS Code / Hermes）

```powershell
# 预览将生成的 Skill 目录和 MCP 配置（不改文件）
soc-agent-setup --targets dsh,vscode,hermes,generic --config .\devices.yaml --dry-run

# 实际写入配置（project 模式写入当前项目；加 --scope user 写入用户主目录）
soc-agent-setup --targets dsh,vscode,hermes,generic --config .\devices.yaml
```

各工具对应的自动接入位置：
- **VS Code 内置 AI**：`.github/skills/`（或 `~/.copilot/skills/`）+ `.vscode/mcp.json`
- **DeepSeek Harness (`dsh`)**：`.agents/skills/` + `.agents/mcp.soc-gdb.json`（按此片段添加到 Harness MCP Client 插件）
- **Hermes Agent**：`~/.hermes/skills/embedded/` + `~/.hermes/config.yaml`（聊天中执行 `/reload-mcp` 生效）
- **其他 Agent (Claude Code / Cursor 等)**：`.agents/skills/` + `.mcp.json`

### 5. 远程编译服务器 HTTP 模式（可选）

如果希望把 `soc-gdb-mcp` 直接跑在 Linux 编译服务器上供多台 Windows 客户端连接：

```bash
soc-gdb-mcp --transport streamable-http --host 0.0.0.0 --port 8765 --config /path/to/devices.yaml
```

---

## 运行自动化测试

```powershell
pytest -v
```
