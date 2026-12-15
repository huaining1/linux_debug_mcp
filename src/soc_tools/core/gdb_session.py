"""交叉 GDB/MI2 持久化调试会话管理器（支持 local / WSL2 / SSH 后端与板端 gdbserver 托管）。

核心特性：
- 纯 Python 实现 GDB/MI2 递归下降解析器 + 后台线程管道读取，跨 Windows / WSL / Linux 稳定运行；
- 支持三种交叉 GDB 运行后端：本机直跑（local）、Windows 调 WSL2（wsl）、远程 Linux 编译机（ssh，支持 `-R` 反向隧道跨网段直连板子）；
- 通过 Telnet 自动检测并托管板端 `gdbserver`：缺失时按芯片架构通过 TFTP 自动推送至 `/tmp/gdbserver`；
- 支持 `launch`（拉起程序）、`attach`（按 PID/进程名挂载）、`coredump`（离线分析）三种模式；
- 执行控制（continue/next/step/finish）强制带超时自动中断，避免目标板卡死导致 AI Agent 永久挂起。
"""

from __future__ import annotations

import logging
import posixpath
import random
import re
import secrets
import shlex
import subprocess
import tempfile
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from soc_tools.core.config import GdbBackendConfig, ResolvedDevice
from soc_tools.core.deployer import SocDeployer
from soc_tools.core.telnet_client import TelnetClient

logger = logging.getLogger(__name__)

# 单次返回给大模型的文本截断上限，防止超长输出撑爆上下文
MAX_OUTPUT_CHARS = 12000


class GdbSessionError(RuntimeError):
    """GDB 会话启动、连接、命令执行或板端 gdbserver 托管失败时抛出。"""


# ---------------------------------------------------------------------------
# 纯 Python GDB/MI2 协议输出解析器（兼容 Windows 与 Linux 管道）
# ---------------------------------------------------------------------------


@dataclass
class MiRecord:
    """单行 GDB/MI2 输出解析结果。"""

    record_type: Literal["result", "exec", "status", "notify", "console", "target", "log", "prompt"]
    token: int | None = None
    klass: str = ""
    payload: Any = None
    raw: str = ""


class _MiParser:
    """GDB/MI2 键值、元组 `{}`、列表 `[]` 与 C 转义字符串递归下降解析器。"""

    def __init__(self, text: str) -> None:
        self.s = text
        self.i = 0
        self.n = len(text)

    def _peek(self) -> str:
        return self.s[self.i] if self.i < self.n else ""

    def parse_c_string(self) -> str:
        """解析 MI2 中带 C 风格转义的双引号字符串。"""
        if self._peek() != '"':
            return ""
        self.i += 1
        out: list[str] = []
        while self.i < self.n:
            ch = self.s[self.i]
            self.i += 1
            if ch == '"':
                break
            if ch == "\\" and self.i < self.n:
                esc = self.s[self.i]
                self.i += 1
                if esc == "n":
                    out.append("\n")
                elif esc == "r":
                    out.append("\r")
                elif esc == "t":
                    out.append("\t")
                elif esc in ('"', "\\"):
                    out.append(esc)
                elif esc == "x" and self.i + 2 <= self.n:
                    hex_str = self.s[self.i : self.i + 2]
                    try:
                        out.append(chr(int(hex_str, 16)))
                        self.i += 2
                    except ValueError:
                        out.append("\\x")
                elif esc in "01234567":
                    oct_digits = esc
                    for _ in range(2):
                        if self.i < self.n and self.s[self.i] in "01234567":
                            oct_digits += self.s[self.i]
                            self.i += 1
                        else:
                            break
                    out.append(chr(int(oct_digits, 8)))
                else:
                    out.append(esc)
            else:
                out.append(ch)
        return "".join(out)

    def parse_ident(self) -> str:
        start = self.i
        while self.i < self.n and (self.s[self.i].isalnum() or self.s[self.i] in "-_"):
            self.i += 1
        return self.s[start : self.i]

    def parse_value(self) -> Any:
        ch = self._peek()
        if ch == '"':
            return self.parse_c_string()
        if ch == "{":
            return self.parse_tuple()
        if ch == "[":
            return self.parse_list()
        start = self.i
        while self.i < self.n and self.s[self.i] not in ",}]":
            self.i += 1
        return self.s[start : self.i]

    def parse_tuple(self) -> dict[str, Any]:
        result: dict[str, Any] = {}
        if self._peek() == "{":
            self.i += 1
        while self.i < self.n and self._peek() != "}":
            key = self.parse_ident()
            if self._peek() == "=":
                self.i += 1
                val = self.parse_value()
            else:
                val = True
            if key:
                if key in result:
                    existing = result[key]
                    if isinstance(existing, list):
                        existing.append(val)
                    else:
                        result[key] = [existing, val]
                else:
                    result[key] = val
            if self._peek() == ",":
                self.i += 1
            elif self._peek() != "}":
                self.i += 1
        if self._peek() == "}":
            self.i += 1
        return result

    def parse_list(self) -> list[Any]:
        items: list[Any] = []
        keyed_pairs: list[tuple[str, Any]] = []
        all_keyed = True

        if self._peek() == "[":
            self.i += 1
        while self.i < self.n and self._peek() != "]":
            save = self.i
            ch = self._peek()
            if ch in ('"', "{", "["):
                all_keyed = False
                items.append(self.parse_value())
            else:
                key = self.parse_ident()
                if key and self._peek() == "=":
                    self.i += 1
                    val = self.parse_value()
                    keyed_pairs.append((key, val))
                    items.append({key: val})
                else:
                    self.i = save
                    all_keyed = False
                    items.append(self.parse_value())
            if self._peek() == ",":
                self.i += 1
            elif self._peek() != "]":
                self.i += 1
        if self._peek() == "]":
            self.i += 1

        # 将形如 stack=[frame={...},frame={...}] 的同构键列表扁平化为 [{...}, {...}]，方便 AI 直接阅读
        if keyed_pairs and all_keyed:
            keys = {k for k, _ in keyed_pairs}
            if len(keys) == 1:
                return [v for _, v in keyed_pairs]
        return items

    def parse_results(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        while self.i < self.n:
            if self._peek() == ",":
                self.i += 1
            key = self.parse_ident()
            if not key:
                break
            if self._peek() == "=":
                self.i += 1
                val = self.parse_value()
            else:
                val = True
            if key in out:
                existing = out[key]
                if isinstance(existing, list):
                    existing.append(val)
                else:
                    out[key] = [existing, val]
            else:
                out[key] = val
        return out


TOKEN_RE = re.compile(r"^(\d+)(.*)$")


def parse_mi_line(line: str) -> MiRecord:
    """将 GDB/MI2 单行标准输出解析为结构化 MiRecord。"""
    s = line.rstrip("\r\n")
    if s.strip() == "(gdb)":
        return MiRecord(record_type="prompt", raw=s)

    if s.startswith("~"):
        p = _MiParser(s[1:])
        return MiRecord(record_type="console", payload=p.parse_c_string(), raw=s)
    if s.startswith("@"):
        p = _MiParser(s[1:])
        return MiRecord(record_type="target", payload=p.parse_c_string(), raw=s)
    if s.startswith("&"):
        p = _MiParser(s[1:])
        return MiRecord(record_type="log", payload=p.parse_c_string(), raw=s)

    token: int | None = None
    rest = s
    m = TOKEN_RE.match(s)
    if m:
        token = int(m.group(1))
        rest = m.group(2)

    prefix_map: dict[str, Literal["result", "exec", "status", "notify"]] = {
        "^": "result",
        "*": "exec",
        "+": "status",
        "=": "notify",
    }
    if rest and rest[0] in prefix_map:
        rtype = prefix_map[rest[0]]
        p = _MiParser(rest[1:])
        klass = p.parse_ident()
        payload = p.parse_results()
        return MiRecord(record_type=rtype, token=token, klass=klass, payload=payload, raw=s)

    # 非 MI 前缀行按普通控制台输出处理
    return MiRecord(record_type="console", payload=s + "\n", raw=s)


# ---------------------------------------------------------------------------
# 路径转换与跨后端 GDB 启动命令构造
# ---------------------------------------------------------------------------


def windows_to_wsl_path(path_str: str) -> str:
    """将 Windows 绝对路径（如 `E:\\work\\app`）转换为 WSL2 路径（`/mnt/e/work/app`）。"""
    if not path_str or path_str.startswith("/"):
        return path_str
    m = re.match(r"^([A-Za-z]):[\\/](.*)$", path_str)
    if m:
        drive = m.group(1).lower()
        rest = m.group(2).replace("\\", "/")
        return f"/mnt/{drive}/{rest}"
    return path_str.replace("\\", "/")


def build_gdb_launch_command(
    gdb_cfg: GdbBackendConfig,
    *,
    reverse_tunnel: tuple[int, str, int] | None = None,
) -> list[str]:
    """根据配置的 backend（local / wsl / ssh）构造交叉 GDB 子进程启动参数。"""
    mi_flag = f"--interpreter={gdb_cfg.mi_version}"
    gdb_args = [gdb_cfg.gdb_path, mi_flag, "--quiet"]

    if gdb_cfg.backend == "local":
        return gdb_args

    if gdb_cfg.backend == "wsl":
        cmd = ["wsl"]
        if gdb_cfg.wsl_distro:
            cmd.extend(["-d", gdb_cfg.wsl_distro])
        cmd.append("--")
        cmd.extend(gdb_args)
        return cmd

    if gdb_cfg.backend == "ssh":
        if not gdb_cfg.ssh_host:
            raise GdbSessionError("gdb.backend is 'ssh' but gdb.ssh_host is not configured.")
        cmd = [
            "ssh",
            "-T",
            "-o",
            "BatchMode=yes",
            "-o",
            "ServerAliveInterval=15",
            "-o",
            "ServerAliveCountMax=3",
        ]
        if gdb_cfg.ssh_port != 22:
            cmd.extend(["-p", str(gdb_cfg.ssh_port)])
        if gdb_cfg.ssh_identity_file:
            cmd.extend(["-i", gdb_cfg.ssh_identity_file])
        # 当远程 Linux 编译机无法直连板子网段时，在同一条 SSH 会话上建立 -R 反向端口隧道
        if reverse_tunnel is not None:
            remote_bind_port, board_ip, board_port = reverse_tunnel
            cmd.extend(
                [
                    "-o",
                    "ExitOnForwardFailure=yes",
                    "-R",
                    f"127.0.0.1:{remote_bind_port}:{board_ip}:{board_port}",
                ]
            )
        remote_cmd = " ".join(shlex.quote(a) for a in gdb_args)
        cmd.extend([gdb_cfg.ssh_host, remote_cmd])
        return cmd

    raise GdbSessionError(f"Unsupported GDB backend: {gdb_cfg.backend!r}")


def _truncate(text: str, limit: int = MAX_OUTPUT_CHARS) -> str:
    """对超长输出做截断保护，避免刷爆 LLM 上下文窗口。"""
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n... [truncated {len(text) - limit} chars]"


# ---------------------------------------------------------------------------
# 持久化 GDB 会话对象与多会话管理器
# ---------------------------------------------------------------------------


@dataclass
class _PendingCommand:
    """等待匹配 MI Token 响应的同步等待槽。"""

    event: threading.Event = field(default_factory=threading.Event)
    result: MiRecord | None = None
    console_lines: list[str] = field(default_factory=list)


class GdbSession:
    """维护单个持久化交叉 GDB/MI2 进程及其对应的板端 `gdbserver` 生命周期。"""

    def __init__(
        self,
        session_id: str,
        device: ResolvedDevice,
        mode: Literal["launch", "attach", "coredump"],
        *,
        symbol_file: str | None = None,
        remote_binary: str | None = None,
        remote_args: list[str] | None = None,
        pid: int | None = None,
        process_name: str | None = None,
        core_file: str | None = None,
        gdbserver_port: int | None = None,
    ) -> None:
        self.session_id = session_id
        self.device = device
        self.mode = mode
        self.symbol_file = symbol_file
        self.remote_binary = remote_binary
        self.remote_args = remote_args or []
        self.pid = pid
        self.process_name = process_name
        self.core_file = core_file
        self.gdbserver_port = gdbserver_port or device.gdb.gdbserver_port

        self.state: Literal["init", "connected", "running", "stopped", "exited", "closed"] = "init"
        self.last_stop: dict[str, Any] | None = None
        self.gdbserver_pid: int | None = None
        self.remote_log_path: str | None = None
        self._remote_log_offset: int = 0
        self._temp_dir: tempfile.TemporaryDirectory[str] | None = None

        self._proc: subprocess.Popen[str] | None = None
        self._reader_thread: threading.Thread | None = None
        self._stderr_thread: threading.Thread | None = None
        self._lock = threading.RLock()
        self._token_seq = 0
        self._pending: dict[int, _PendingCommand] = {}
        self._active_token: int | None = None
        self._stop_event = threading.Event()
        self._console_ring: deque[str] = deque(maxlen=500)
        self._stderr_ring: deque[str] = deque(maxlen=200)
        self.created_at = time.time()

    def info(self) -> dict[str, Any]:
        """返回当前调试会话的摘要状态。"""
        return {
            "session_id": self.session_id,
            "device": self.device.name,
            "device_ip": self.device.ip,
            "arch": self.device.arch,
            "mode": self.mode,
            "state": self.state,
            "gdb_backend": self.device.gdb.backend,
            "gdb_path": self.device.gdb.gdb_path,
            "symbol_file": self.symbol_file,
            "remote_binary": self.remote_binary,
            "gdbserver_pid": self.gdbserver_pid,
            "gdbserver_port": self.gdbserver_port if self.mode != "coredump" else None,
            "last_stop": self.last_stop,
        }

    def start(
        self,
        *,
        kill_existing_gdbserver: bool = True,
        pull_core_from_board: bool = False,
        extra_init_commands: list[str] | None = None,
        connect_timeout: float = 20.0,
    ) -> dict[str, Any]:
        """启动完整调试链路：托管板端 gdbserver -> 拉起交叉 GDB -> 加载符号与 sysroot -> 建立连接。"""
        try:
            target_connect_addr: str | None = None
            reverse_tunnel: tuple[int, str, int] | None = None
            local_core_path: str | None = self.core_file

            if self.mode in ("launch", "attach"):
                self._start_remote_gdbserver(kill_existing=kill_existing_gdbserver)
                if self.device.gdb.backend == "ssh" and self.device.gdb.ssh_reverse_tunnel:
                    tunnel_port = random.randint(21000, 49000)
                    reverse_tunnel = (tunnel_port, self.device.ip, self.gdbserver_port)
                    target_connect_addr = f"127.0.0.1:{tunnel_port}"
                else:
                    target_connect_addr = f"{self.device.ip}:{self.gdbserver_port}"
            elif self.mode == "coredump":
                if not self.core_file:
                    raise GdbSessionError("mode='coredump' requires core_file path.")
                if pull_core_from_board:
                    self._temp_dir = tempfile.TemporaryDirectory(prefix=f"soc_core_{self.session_id}_")
                    dst = Path(self._temp_dir.name) / posixpath.basename(self.core_file)
                    deployer = SocDeployer(self.device)
                    deployer.pull(self.core_file, str(dst))
                    local_core_path = str(dst)

            # 启动交叉 GDB 进程及独立 stdout/stderr 后台读取线程
            argv = build_gdb_launch_command(self.device.gdb, reverse_tunnel=reverse_tunnel)
            logger.info("Starting GDB subprocess: %s", argv)
            try:
                self._proc = subprocess.Popen(
                    argv,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    bufsize=1,
                )
            except FileNotFoundError as exc:
                raise GdbSessionError(
                    f"GDB command not found: {argv[0]!r}. Check gdb.backend / gdb.gdb_path in devices.yaml."
                ) from exc
            except OSError as exc:
                raise GdbSessionError(f"Failed to launch GDB ({argv}): {exc}") from exc

            self._reader_thread = threading.Thread(
                target=self._stdout_loop, name=f"gdb-mi-{self.session_id}", daemon=True
            )
            self._stderr_thread = threading.Thread(
                target=self._stderr_loop, name=f"gdb-err-{self.session_id}", daemon=True
            )
            self._reader_thread.start()
            self._stderr_thread.start()

            # 握手校验 GDB/MI 通道就绪
            self.send_mi("-gdb-version", timeout=connect_timeout)

            # 下发初始化配置、sysroot 与动态库符号搜索路径
            init_cmds = list(self.device.gdb.init_commands)
            if self.device.gdb.sysroot:
                sysroot = self._translate_path(self.device.gdb.sysroot)
                init_cmds.append(f"set sysroot {sysroot}")
            if self.device.gdb.solib_search_paths:
                translated = [self._translate_path(p) for p in self.device.gdb.solib_search_paths]
                init_cmds.append(f"set solib-search-path {':'.join(translated)}")
            if extra_init_commands:
                init_cmds.extend(extra_init_commands)

            for c in init_cmds:
                self.send_console(c, timeout=15.0)

            if self.symbol_file:
                sym = self._translate_path(self.symbol_file)
                self.send_mi(f"-file-exec-and-symbols {self._mi_quote(sym)}", timeout=30.0)

            # 连接板端 gdbserver 或加载离线 CoreDump
            if self.mode in ("launch", "attach") and target_connect_addr:
                self._stop_event.clear()
                res = self.send_mi(f"-target-select remote {target_connect_addr}", timeout=connect_timeout)
                if res.klass == "error":
                    msg = res.payload.get("msg", "unknown error") if isinstance(res.payload, dict) else str(res.payload)
                    raise GdbSessionError(f"Failed to connect to gdbserver at {target_connect_addr}: {msg}")
                self.state = "stopped"
            elif self.mode == "coredump" and local_core_path:
                core_arg = self._translate_path(local_core_path)
                res = self.send_console(f"core-file {shlex.quote(core_arg)}", timeout=30.0)
                if res.get("error"):
                    raise GdbSessionError(f"Failed to load core-file {core_arg}: {res['error']}")
                self.state = "stopped"

            # 连上后顺带抓取初始调用栈方便 AI 立即了解停靠位置
            initial_bt = self.inspect("backtrace", max_frames=10)
            return {
                "ok": True,
                "session": self.info(),
                "initial_backtrace": initial_bt.get("frames", []),
            }
        except Exception:
            self.close()
            raise

    def _translate_path(self, path_str: str) -> str:
        if self.device.gdb.backend == "wsl":
            return windows_to_wsl_path(path_str)
        return path_str

    @staticmethod
    def _mi_quote(val: str) -> str:
        escaped = val.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'

    def _start_remote_gdbserver(self, *, kill_existing: bool = True) -> None:
        """通过 Telnet 检查/自动推送并后台启动板端 `gdbserver`。"""
        if self.mode == "launch" and not self.remote_binary:
            raise GdbSessionError("mode='launch' requires remote_binary (path on the SoC board).")
        if self.mode == "attach" and self.pid is None and not self.process_name:
            raise GdbSessionError("mode='attach' requires either pid or process_name.")

        with TelnetClient(self.device.ip, self.device.telnet) as client:
            # 1. 检测板端是否已有 gdbserver；若缺失且配置了本地路径，则自动通过 TFTP 下发
            remote_gs = self.device.gdb.gdbserver_remote_path
            chk = client.exec_command(
                f"if command -v gdbserver >/dev/null 2>&1; then command -v gdbserver; "
                f"elif [ -x {shlex.quote(remote_gs)} ]; then echo {shlex.quote(remote_gs)}; "
                f"else echo MISSING; fi",
                timeout=15.0,
            )
            gs_bin = chk.stdout.strip().splitlines()[-1].strip() if chk.stdout.strip() else "MISSING"

            if gs_bin == "MISSING":
                local_gs = self.device.gdb.gdbserver_local_path
                if not local_gs:
                    raise GdbSessionError(
                        f"gdbserver is not installed on {self.device.name} ({self.device.arch}), "
                        f"and gdb.gdbserver_local_path is not configured in devices.yaml. "
                        f"Point gdb.gdbserver_local_path to your toolchain's {self.device.arch} gdbserver "
                        f"so soc-gdb-mcp can auto-push it to {remote_gs} via TFTP."
                    )
                logger.info("Auto-provisioning gdbserver to %s:%s", self.device.name, remote_gs)
                deployer = SocDeployer(self.device)
                deployer.push(local_gs, remote_gs, force_path=True, client=client)
                chm = client.exec_command(f"chmod 0755 {shlex.quote(remote_gs)}", timeout=10.0)
                if chm.exit_code != 0:
                    raise GdbSessionError(f"Failed to chmod gdbserver at {remote_gs}: {chm.stdout}")
                gs_bin = remote_gs

            # 2. 清理占用同一端口的残留 gdbserver 进程
            if kill_existing:
                client.exec_command(
                    f"if command -v fuser >/dev/null 2>&1; then fuser -k {self.gdbserver_port}/tcp >/dev/null 2>&1 || true; fi",
                    timeout=10.0,
                )

            # 3. attach 模式下按进程名查找 PID
            attach_pid = self.pid
            if self.mode == "attach" and attach_pid is None and self.process_name:
                qname = shlex.quote(self.process_name)
                pid_cmd = (
                    f"if command -v pidof >/dev/null 2>&1; then pidof {qname} | awk '{{print $1}}'; "
                    f"else ps | awk -v p={qname} '$0 ~ p && $0 !~ /awk|gdbserver/ {{print $1; exit}}'; fi"
                )
                pres = client.exec_command(pid_cmd, timeout=10.0)
                pid_str = pres.stdout.strip().splitlines()[-1].strip() if pres.stdout.strip() else ""
                if not pid_str.isdigit():
                    raise GdbSessionError(
                        f"Could not find running process '{self.process_name}' on {self.device.name}."
                    )
                attach_pid = int(pid_str)
                self.pid = attach_pid

            # 4. 后台脱离终端拉起 gdbserver，并将目标程序输出重定向到日志文件供 AI 增量读取
            self.remote_log_path = f"/tmp/.soc_gdb_{self.session_id}.log"
            q_log = shlex.quote(self.remote_log_path)
            if self.mode == "launch":
                assert self.remote_binary is not None
                arg_str = " ".join(shlex.quote(a) for a in self.remote_args)
                target_part = f"{shlex.quote(self.remote_binary)} {arg_str}".strip()
                launch_cmd = (
                    f"rm -f {q_log}; "
                    f"nohup {shlex.quote(gs_bin)} :{self.gdbserver_port} {target_part} "
                    f">{q_log} 2>&1 </dev/null & echo $!"
                )
            else:
                launch_cmd = (
                    f"rm -f {q_log}; "
                    f"nohup {shlex.quote(gs_bin)} --attach :{self.gdbserver_port} {attach_pid} "
                    f">{q_log} 2>&1 </dev/null & echo $!"
                )

            lres = client.exec_command(launch_cmd, timeout=15.0)
            pid_line = lres.stdout.strip().splitlines()[-1].strip() if lres.stdout.strip() else ""
            if not pid_line.isdigit():
                raise GdbSessionError(
                    f"Failed to launch gdbserver on {self.device.name}. Output: {lres.stdout!r}"
                )
            self.gdbserver_pid = int(pid_line)

            # 5. 短暂等待后检查 gdbserver 进程是否存活，避免架构不匹配或参数错误静默退出
            time.sleep(0.5)
            alive = client.exec_command(
                f"kill -0 {self.gdbserver_pid} 2>/dev/null && echo ALIVE || (echo DEAD; cat {q_log} 2>/dev/null)",
                timeout=10.0,
            )
            if "ALIVE" not in alive.stdout:
                raise GdbSessionError(
                    f"gdbserver (pid {self.gdbserver_pid}) exited immediately on {self.device.name}:\n{alive.stdout}"
                )

    def _stdout_loop(self) -> None:
        """后台读取 GDB 标准输出，按 Token 分发命令结果并追踪异步 *running/*stopped 状态。"""
        assert self._proc is not None and self._proc.stdout is not None
        try:
            for line in self._proc.stdout:
                rec = parse_mi_line(line)
                with self._lock:
                    if rec.record_type == "console" and isinstance(rec.payload, str):
                        self._console_ring.append(rec.payload)
                        if self._active_token is not None and self._active_token in self._pending:
                            self._pending[self._active_token].console_lines.append(rec.payload)
                    elif rec.record_type == "target" and isinstance(rec.payload, str):
                        self._console_ring.append(rec.payload)
                    elif rec.record_type == "exec":
                        if rec.klass == "running":
                            self.state = "running"
                            self._stop_event.clear()
                        elif rec.klass == "stopped":
                            self.state = "stopped"
                            self.last_stop = rec.payload if isinstance(rec.payload, dict) else {"raw": rec.raw}
                            if isinstance(self.last_stop, dict) and str(self.last_stop.get("reason", "")).startswith(
                                "exited"
                            ):
                                self.state = "exited"
                            self._stop_event.set()
                    elif rec.record_type == "result":
                        tok = rec.token
                        if tok is not None and tok in self._pending:
                            pending = self._pending[tok]
                            pending.result = rec
                            if self._active_token == tok:
                                self._active_token = None
                            pending.event.set()
                        elif self._active_token is not None and self._active_token in self._pending:
                            pending = self._pending[self._active_token]
                            pending.result = rec
                            self._active_token = None
                            pending.event.set()
        except Exception as exc:
            logger.debug("GDB stdout loop ended (%s): %s", self.session_id, exc)
        finally:
            # 进程意外退出时唤醒全部阻塞等待者
            with self._lock:
                if self.state != "closed":
                    self.state = "exited"
                self._stop_event.set()
                for pending in self._pending.values():
                    pending.event.set()

    def _stderr_loop(self) -> None:
        assert self._proc is not None and self._proc.stderr is not None
        try:
            for line in self._proc.stderr:
                with self._lock:
                    self._stderr_ring.append(line)
        except Exception:
            pass

    def send_mi(self, mi_command: str, *, timeout: float = 20.0) -> MiRecord:
        """发送一条带递增 Token 的 MI2 命令并阻塞等待对应结果记录。"""
        if self._proc is None or self._proc.stdin is None or self._proc.poll() is not None:
            stderr_tail = "".join(self._stderr_ring)[-500:]
            raise GdbSessionError(f"GDB process is not running. stderr: {stderr_tail}")

        with self._lock:
            self._token_seq += 1
            token = self._token_seq
            pending = _PendingCommand()
            self._pending[token] = pending
            self._active_token = token
            wire = f"{token}{mi_command}\n"
            try:
                self._proc.stdin.write(wire)
                self._proc.stdin.flush()
            except OSError as exc:
                self._pending.pop(token, None)
                raise GdbSessionError(f"Failed writing to GDB stdin: {exc}") from exc

        finished = pending.event.wait(timeout=timeout)
        with self._lock:
            self._pending.pop(token, None)

        if not finished or pending.result is None:
            stderr_tail = "".join(self._stderr_ring)[-400:]
            raise GdbSessionError(
                f"Timed out after {timeout}s waiting for GDB MI response to {mi_command!r}. "
                f"stderr: {stderr_tail}"
            )
        res = pending.result
        if pending.console_lines and isinstance(res.payload, dict):
            res.payload.setdefault("_console", "".join(pending.console_lines))
        return res

    def send_console(self, command: str, *, timeout: float = 20.0) -> dict[str, Any]:
        """通过 `-interpreter-exec console` 执行原始 GDB 控制台命令。"""
        rec = self.send_mi(f"-interpreter-exec console {self._mi_quote(command)}", timeout=timeout)
        console = ""
        if isinstance(rec.payload, dict):
            console = str(rec.payload.get("_console", ""))
        if rec.klass == "error":
            err = rec.payload.get("msg", str(rec.payload)) if isinstance(rec.payload, dict) else str(rec.payload)
            return {"ok": False, "command": command, "error": err, "output": _truncate(console)}
        return {"ok": True, "command": command, "output": _truncate(console)}

    def manage_breakpoint(
        self,
        action: Literal["add", "delete", "list", "enable", "disable", "watch"],
        *,
        location: str | None = None,
        breakpoint_id: int | None = None,
        condition: str | None = None,
        ignore_count: int | None = None,
    ) -> dict[str, Any]:
        """管理断点与数据观察点（新增、条件断点、启用/禁用、删除、列举）。"""
        if action == "list":
            rec = self.send_mi("-break-list")
            if rec.klass == "error":
                return {"ok": False, "error": rec.payload}
            body = rec.payload.get("BreakpointTable", {}).get("body", []) if isinstance(rec.payload, dict) else []
            return {"ok": True, "breakpoints": body}

        if action == "add":
            if not location:
                raise GdbSessionError("location is required for breakpoint action='add' (e.g. 'main' or 'foo.c:42').")
            parts = ["-break-insert"]
            if condition:
                parts.extend(["-c", self._mi_quote(condition)])
            if ignore_count is not None and ignore_count > 0:
                parts.extend(["-i", str(ignore_count)])
            parts.append(self._mi_quote(location))
            rec = self.send_mi(" ".join(parts))
            if rec.klass == "error":
                return {"ok": False, "error": rec.payload.get("msg", rec.payload)}
            return {"ok": True, "breakpoint": rec.payload.get("bkpt", rec.payload)}

        if action == "watch":
            if not location:
                raise GdbSessionError("location (variable/expression) is required for action='watch'.")
            rec = self.send_mi(f"-break-watch {self._mi_quote(location)}")
            if rec.klass == "error":
                return {"ok": False, "error": rec.payload.get("msg", rec.payload)}
            return {"ok": True, "watchpoint": rec.payload}

        if action in ("delete", "enable", "disable"):
            if breakpoint_id is None:
                raise GdbSessionError(f"breakpoint_id is required for action={action!r}.")
            cmd = {"delete": "-break-delete", "enable": "-break-enable", "disable": "-break-disable"}[action]
            rec = self.send_mi(f"{cmd} {breakpoint_id}")
            if rec.klass == "error":
                return {"ok": False, "error": rec.payload.get("msg", rec.payload)}
            return {"ok": True, "action": action, "breakpoint_id": breakpoint_id}

        raise GdbSessionError(f"Unsupported breakpoint action: {action!r}")

    def exec_control(
        self,
        action: Literal["continue", "next", "step", "finish", "interrupt", "until"],
        *,
        location: str | None = None,
        timeout: float = 15.0,
    ) -> dict[str, Any]:
        """执行流控制：若目标程序在 `timeout` 秒内未停靠，自动发送 `-exec-interrupt` 防止死等。"""
        if action == "interrupt":
            self._stop_event.clear()
            rec = self.send_mi("-exec-interrupt", timeout=5.0)
            stopped = self._stop_event.wait(timeout=min(timeout, 5.0))
            return {
                "ok": rec.klass != "error",
                "action": "interrupt",
                "state": self.state,
                "stopped": stopped,
                "stop": self.last_stop,
            }

        cmd_map = {
            "continue": "-exec-continue",
            "next": "-exec-next",
            "step": "-exec-step",
            "finish": "-exec-finish",
        }
        if action == "until":
            if not location:
                raise GdbSessionError("location is required for action='until'.")
            mi_cmd = f"-exec-until {self._mi_quote(location)}"
        else:
            mi_cmd = cmd_map[action]

        self._stop_event.clear()
        rec = self.send_mi(mi_cmd, timeout=10.0)
        if rec.klass == "error":
            return {
                "ok": False,
                "action": action,
                "state": self.state,
                "error": rec.payload.get("msg", rec.payload) if isinstance(rec.payload, dict) else str(rec.payload),
            }

        stopped = self._stop_event.wait(timeout=timeout)
        auto_interrupted = False
        if not stopped and self.state == "running":
            # 超时保护：主动打断仍在运行的板端进程，把当前卡死位置回传给 AI 分析
            auto_interrupted = True
            try:
                self.send_mi("-exec-interrupt", timeout=3.0)
                stopped = self._stop_event.wait(timeout=3.0)
            except GdbSessionError:
                pass

        return {
            "ok": True,
            "action": action,
            "state": self.state,
            "timed_out": auto_interrupted,
            "auto_interrupted": auto_interrupted,
            "stop": self.last_stop,
        }

    def inspect(
        self,
        what: Literal["backtrace", "locals", "args", "eval", "registers", "memory", "source", "summary"],
        *,
        expression: str | None = None,
        frame: int = 0,
        max_frames: int = 25,
        address: str | None = None,
        count: int = 64,
    ) -> dict[str, Any]:
        """检查停靠状态下的调用栈、局部变量、参数、表达式求值、寄存器、内存或源码上下文。"""
        if frame > 0 and what in ("locals", "args", "eval", "source"):
            self.send_mi(f"-stack-select-frame {frame}", timeout=10.0)

        if what == "backtrace":
            rec = self.send_mi(f"-stack-list-frames 0 {max(0, max_frames - 1)}", timeout=15.0)
            if rec.klass == "error":
                return {"ok": False, "error": rec.payload}
            frames = rec.payload.get("stack", []) if isinstance(rec.payload, dict) else []
            return {"ok": True, "state": self.state, "frames": frames}

        if what == "locals":
            rec = self.send_mi("-stack-list-locals --simple-values", timeout=15.0)
            if rec.klass == "error":
                return {"ok": False, "error": rec.payload}
            return {"ok": True, "frame": frame, "locals": rec.payload.get("locals", [])}

        if what == "args":
            rec = self.send_mi(f"-stack-list-arguments --simple-values {frame} {frame}", timeout=15.0)
            if rec.klass == "error":
                return {"ok": False, "error": rec.payload}
            return {"ok": True, "frame": frame, "args": rec.payload.get("stack-args", [])}

        if what == "eval":
            if not expression:
                raise GdbSessionError("expression is required for inspect(what='eval').")
            rec = self.send_mi(f"-data-evaluate-expression {self._mi_quote(expression)}", timeout=15.0)
            if rec.klass == "error":
                return {"ok": False, "expression": expression, "error": rec.payload.get("msg", rec.payload)}
            val = rec.payload.get("value", "") if isinstance(rec.payload, dict) else str(rec.payload)
            return {"ok": True, "expression": expression, "value": _truncate(str(val))}

        if what == "registers":
            names_rec = self.send_mi("-data-list-register-names", timeout=10.0)
            vals_rec = self.send_mi("-data-list-register-values x", timeout=10.0)
            if vals_rec.klass == "error":
                return {"ok": False, "error": vals_rec.payload}
            names = names_rec.payload.get("register-names", []) if isinstance(names_rec.payload, dict) else []
            raw_vals = vals_rec.payload.get("register-values", []) if isinstance(vals_rec.payload, dict) else []
            regs: dict[str, str] = {}
            for item in raw_vals:
                if isinstance(item, dict) and "number" in item and "value" in item:
                    idx = int(item["number"])
                    rname = names[idx] if idx < len(names) and names[idx] else f"r{idx}"
                    regs[rname] = item["value"]
            return {"ok": True, "registers": regs}

        if what == "memory":
            if not address:
                raise GdbSessionError("address (or pointer expression) is required for inspect(what='memory').")
            clamped = max(1, min(count, 1024))
            rec = self.send_mi(f"-data-read-memory-bytes {self._mi_quote(address)} {clamped}", timeout=15.0)
            if rec.klass == "error":
                return {"ok": False, "error": rec.payload.get("msg", rec.payload)}
            return {"ok": True, "address": address, "bytes": clamped, "memory": rec.payload.get("memory", [])}

        if what == "source":
            return self.send_console("list", timeout=10.0)

        if what == "summary":
            bt = self.inspect("backtrace", max_frames=min(max_frames, 12))
            loc = self.inspect("locals", frame=0)
            return {
                "ok": True,
                "state": self.state,
                "stop": self.last_stop,
                "backtrace": bt.get("frames", []),
                "locals": loc.get("locals", []),
            }

        raise GdbSessionError(f"Unsupported inspect target: {what!r}")

    def threads(self, *, select_thread_id: int | None = None) -> dict[str, Any]:
        """列举进程全部线程及其当前栈帧，可选切换活动线程。"""
        if select_thread_id is not None:
            srec = self.send_mi(f"-thread-select {select_thread_id}", timeout=10.0)
            if srec.klass == "error":
                return {"ok": False, "error": srec.payload}
        rec = self.send_mi("-thread-info", timeout=15.0)
        if rec.klass == "error":
            return {"ok": False, "error": rec.payload}
        return {
            "ok": True,
            "current_thread_id": rec.payload.get("current-thread-id"),
            "threads": rec.payload.get("threads", []),
        }

    def read_target_output(self, *, max_bytes: int = 8192) -> dict[str, Any]:
        """按偏移量增量读取被调试程序在板端产生的 stdout/stderr 日志。"""
        if not self.remote_log_path:
            return {"ok": True, "output": "", "note": "No remote gdbserver log (coredump mode)."}
        q_log = shlex.quote(self.remote_log_path)
        start_byte = self._remote_log_offset + 1
        cmd = (
            f"if [ -f {q_log} ]; then "
            f"sz=$(wc -c < {q_log} | tr -d ' '); echo SIZE:$sz; "
            f"tail -c +{start_byte} {q_log} | head -c {max_bytes}; "
            f"else echo SIZE:0; fi"
        )
        with TelnetClient(self.device.ip, self.device.telnet) as client:
            res = client.exec_command(cmd, timeout=15.0)
        lines = res.stdout.splitlines()
        new_size = self._remote_log_offset
        body_lines = lines
        if lines and lines[0].startswith("SIZE:"):
            try:
                new_size = int(lines[0][5:].strip())
            except ValueError:
                pass
            body_lines = lines[1:]
        text = "\n".join(body_lines)
        self._remote_log_offset = max(self._remote_log_offset, min(new_size, self._remote_log_offset + max_bytes))
        return {
            "ok": True,
            "remote_log_path": self.remote_log_path,
            "total_bytes": new_size,
            "offset": self._remote_log_offset,
            "output": _truncate(text),
        }

    def close(self) -> dict[str, Any]:
        """优雅退出交叉 GDB，并自动终止清理板端残留 `gdbserver` 进程与临时日志。"""
        self.state = "closed"
        if self._proc is not None:
            try:
                if self._proc.poll() is None and self._proc.stdin is not None:
                    self._proc.stdin.write("-gdb-exit\n")
                    self._proc.stdin.flush()
                    self._proc.wait(timeout=3.0)
            except Exception:
                pass
            if self._proc.poll() is None:
                try:
                    self._proc.terminate()
                    self._proc.wait(timeout=2.0)
                except Exception:
                    try:
                        self._proc.kill()
                    except Exception:
                        pass
            self._proc = None

        cleaned_remote = False
        if self.gdbserver_pid is not None or self.remote_log_path is not None:
            try:
                with TelnetClient(self.device.ip, self.device.telnet) as client:
                    cmds: list[str] = []
                    if self.gdbserver_pid is not None:
                        cmds.append(f"kill -9 {self.gdbserver_pid} 2>/dev/null || true")
                    if self.remote_log_path:
                        cmds.append(f"rm -f {shlex.quote(self.remote_log_path)} 2>/dev/null || true")
                    if cmds:
                        client.exec_command("; ".join(cmds), timeout=10.0)
                        cleaned_remote = True
            except Exception as exc:
                logger.warning("Failed cleaning up remote gdbserver on %s: %s", self.device.name, exc)
            self.gdbserver_pid = None

        if self._temp_dir is not None:
            try:
                self._temp_dir.cleanup()
            except Exception:
                pass
            self._temp_dir = None

        return {
            "ok": True,
            "session_id": self.session_id,
            "cleaned_remote_gdbserver": cleaned_remote,
        }


class GdbSessionManager:
    """线程安全的多设备并发 GDB 调试会话池。"""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._sessions: dict[str, GdbSession] = {}

    def start_session(
        self,
        device: ResolvedDevice,
        mode: Literal["launch", "attach", "coredump"],
        *,
        symbol_file: str | None = None,
        remote_binary: str | None = None,
        remote_args: list[str] | None = None,
        pid: int | None = None,
        process_name: str | None = None,
        core_file: str | None = None,
        gdbserver_port: int | None = None,
        kill_existing_gdbserver: bool = True,
        pull_core_from_board: bool = False,
        extra_init_commands: list[str] | None = None,
    ) -> dict[str, Any]:
        """创建并启动一个新的 GDB 调试会话，登记到会话池。"""
        session_id = f"{device.name}-{secrets.token_hex(3)}"
        sess = GdbSession(
            session_id=session_id,
            device=device,
            mode=mode,
            symbol_file=symbol_file,
            remote_binary=remote_binary,
            remote_args=remote_args,
            pid=pid,
            process_name=process_name,
            core_file=core_file,
            gdbserver_port=gdbserver_port,
        )
        res = sess.start(
            kill_existing_gdbserver=kill_existing_gdbserver,
            pull_core_from_board=pull_core_from_board,
            extra_init_commands=extra_init_commands,
        )
        with self._lock:
            self._sessions[session_id] = sess
        return res

    def get(self, session_id: str) -> GdbSession:
        """按 session_id 获取活动会话。"""
        with self._lock:
            sess = self._sessions.get(session_id)
        if sess is None:
            active = list(self._sessions.keys())
            raise GdbSessionError(
                f"Unknown GDB session_id '{session_id}'. Active sessions: {active or '(none)'}"
            )
        return sess

    def list_sessions(self) -> list[dict[str, Any]]:
        """列举当前全部活跃调试会话摘要。"""
        with self._lock:
            return [s.info() for s in self._sessions.values()]

    def stop_session(self, session_id: str) -> dict[str, Any]:
        """关闭指定调试会话并从会话池移除。"""
        with self._lock:
            sess = self._sessions.pop(session_id, None)
        if sess is None:
            raise GdbSessionError(f"Unknown GDB session_id '{session_id}'.")
        return sess.close()

    def stop_all(self) -> None:
        """进程退出兜底：关闭并清理全部活跃会话与板端 gdbserver。"""
        with self._lock:
            sessions = list(self._sessions.values())
            self._sessions.clear()
        for sess in sessions:
            try:
                sess.close()
            except Exception:
                pass
