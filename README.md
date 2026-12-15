# soc-dev-tools — Linux SoC 自动 TFTP 更新 CLI + GDB 闭环调试 MCP

面向嵌入式 Linux SoC（如 **全志 T113 / V3s**、**国芯 GX3201H** 等 Buildroot/BusyBox 设备）的通用 AI Agent 工具链，**一次安装，所有主流 Agent 工具和人工终端通用**：

- **DeepSeek Harness (`dsh`)**
- **VS Code 内置 AI (GitHub Copilot Agent Mode)**
- **Hermes Agent**
- **Claude Code / Cursor / Codex / 任意支持终端或 MCP 的 Agent**

---

## 给 AI Agent 的一键自动安装指引（推荐）

如果你是 **DeepSeek Harness (`dsh`)、VS Code AI、Hermes** 等 AI Agent，被用户要求安装本仓库，请**严格按以下持久化步骤执行**（切勿 clone 到 `/tmp` 临时目录，且在 Windows 上避免运行可能被策略拦截的 `Activate.ps1`）：

### Windows (PowerShell)

```powershell
# 1. 克隆到持久化用户目录（若已存在则 git pull 更新）
$repoDir = Join-Path $env:USERPROFILE ".soc-tools\linux_debug_mcp"
New-Item -ItemType Directory -Force -Path (Split-Path $repoDir) | Out-Null
if (Test-Path $repoDir) { git -C $repoDir pull } else { git clone https://github.com/huaining1/linux_debug_mcp.git $repoDir }

# 2. 创建独立虚拟环境并安装（直接调用 python.exe，绕开 PowerShell Activate.ps1 执行策略限制）
python -m venv "$repoDir\.venv"
& "$repoDir\.venv\Scripts\python.exe" -m pip install -e "$repoDir"
# 若默认 PyPI 较慢，可追加：-i https://pypi.tuna.tsinghua.edu.cn/simple

# 3. 初始化用户级配置文件（若尚不存在）
$cfgFile = Join-Path $env:USERPROFILE ".soc-tools\devices.yaml"
if (-not (Test-Path $cfgFile)) { Copy-Item "$repoDir\configs\devices.example.yaml" $cfgFile }

# 4. 写入当前 Agent 对应的全局 Skill 与 MCP 配置（按需选择 dsh,vscode,hermes,generic）
& "$repoDir\.venv\Scripts\soc-agent-setup.exe" --targets dsh,vscode,hermes,generic --scope user --config $cfgFile

# 5. 验证安装并扫描本机局域网内可 Telnet 的板卡
& "$repoDir\.venv\Scripts\soc-tftp.exe" --config $cfgFile --json scan
```

### Linux / WSL2 / macOS (Bash)

```bash
# 1. 克隆到持久化用户目录
REPO_DIR="$HOME/.soc-tools/linux_debug_mcp"
mkdir -p "$HOME/.soc-tools"
if [ -d "$REPO_DIR" ]; then git -C "$REPO_DIR" pull; else git clone https://github.com/huaining1/linux_debug_mcp.git "$REPO_DIR"; fi

# 2. 创建独立虚拟环境并安装
python3 -m venv "$REPO_DIR/.venv"
"$REPO_DIR/.venv/bin/python" -m pip install -e "$REPO_DIR"

# 3. 初始化用户级配置文件（若尚不存在）
CFG_FILE="$HOME/.soc-tools/devices.yaml"
[ -f "$CFG_FILE" ] || cp "$REPO_DIR/configs/devices.example.yaml" "$CFG_FILE"

# 4. 同步全局 Skill 与 MCP 配置
"$REPO_DIR/.venv/bin/soc-agent-setup" --targets dsh,vscode,hermes,generic --scope user --config "$CFG_FILE"

# 5. 验证安装并扫描本机局域网内可 Telnet 的板卡
"$REPO_DIR/.venv/bin/soc-tftp" --config "$CFG_FILE" --json scan
```

> **安装完成后提示用户**：
> 1. 后续向板卡推文件或体检时，用户只需在对话里告知设备 IP/密码，Agent 可直接传参执行或调 `soc-tftp device set` 自动保存到 `devices.yaml`，无需手工编辑 YAML；
> 2. Windows 首次执行内置临时 TFTP 传输时，如弹出防火墙提示，请允许 Python 在专用网络通信。

---

## 核心特性

1. **自动 TFTP 下载/上传/原子更新 CLI（`soc-tftp`）+ 开放标准 Skill**
   - **局域网高速发现（`scan`）**：自动识别本机主网卡私网网段，约 1~2 秒扫描开放 Telnet 的全部在线板卡，通过系统 ARP 表零耗时读取板卡唯一 **MAC 地址**，支持按 MAC 识别同款多板 DHCP 换 IP 并可选 `--sync-ips` 自动回写。
   - **免手改配置**：支持直接传 IPv4 地址（支持无 `devices.yaml` 零配置运行）、已有别名通过 `--ip` 临时覆写，以及 `device set/remove`、`--save-as` 自动维护配置。
   - **纯 Python 内置临时 TFTP Server**：自动识别连接目标板的本机网卡 IP、自动分配空闲高端口（不与 `TFTPSvr.exe` / `tftpd64.exe` 抢 69 端口）、支持 `blksize` 提速与 >32MB 文件块号回绕；单次任务只暴露单个文件，传完自动关闭。同时支持 `--external-tftp-dir` 外部 TFTP 目录兜底模式。
   - **跨平台纯 Socket Telnet 客户端**：兼容 Python 3.10~3.13+（不依赖废弃 `telnetlib`），支持每台设备独立账号密码、ANSI 转义过滤、唯一结束符精确抓取真实退出码。
   - **安全原子更新（`update` / `rollback`）**：支持可执行程序、`.so` 动态库、配置文件；先传 `/tmp` 暂存 → `md5sum` 校验 → 备份 `.bak` → 目标挂载点原子 `mv -f`（规避 `Text file busy` 与 `.so` 覆写 `SIGBUS`）→ 自动 CRLF 转 LF → `sync` → 可选启停命令。
   - **远程编译机直传**：源文件路径支持 `ssh://user@build-server/abs/path/to/app`，自动通过 `scp` 拉取后经本机临时 TFTP 推给板子。

2. **GDB 闭环调试 MCP Server（`soc-gdb-mcp`）**
   - 标准 **MCP 协议**（默认 `stdio`，可选 `streamable-http`），精简 11 个高内聚工具（含设备扫描、免手改配置与完整 GDB 闭环调试），适配 DeepSeek / Claude / GPT 等各类底座模型。
   - 基于 **GDB/MI2**（兼容老版本国芯 C-SKY GDB 与新版 Buildroot ARM GDB）。
   - 支持 **`local` / `wsl` / `ssh`（含自动 `-R` 反向隧道）** 三种交叉 GDB 运行后端，完美衔接“Windows 连板子 + WSL2/远程 Linux 编译机”的团队开发环境。
   - 板端缺失 `gdbserver` 时，自动从配置的 `gdbserver_local_path` 通过 TFTP 推送到 `/tmp/gdbserver` 并赋权启动；支持 `launch` / `attach` / `coredump` 三种调试模式。
   - 执行控制（`continue`/`next`/`step`/`finish`）强制带超时自动中断保护，防止目标板死循环卡死 Agent。

---

## 快速开始

### 1. 手动开发安装

```powershell
# 在项目目录下使用虚拟环境安装（无需触发 PowerShell Activate.ps1 策略）
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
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
