"""面向嵌入式 BusyBox/Buildroot Linux SoC 的纯 Socket Telnet 客户端。

设计要点：
- 不依赖 Python 3.13 已移除的标准库 `telnetlib`，也不依赖 Linux 专属 PTY；
- 完整处理 RFC 854 IAC 协议协商与 ANSI 终端彩色转义符；
- 使用唯一分割标记（Sentinel）精准提取命令输出与真实 `$?` 退出码，无需依赖 sleep 猜测超时；
- 内置防变砖高危命令拦截（如 `rm -rf /`、`dd` 直写 Flash、`reboot` 等）。
"""

from __future__ import annotations

import re
import secrets
import socket
import time
from dataclasses import dataclass

from soc_tools.core.config import TelnetConfig

# RFC 854 Telnet 协议控制字节定义
IAC = 255   # Interpret As Command（命令起始符）
DONT = 254  # 拒绝对方启用某选项
DO = 253    # 请求对方启用某选项
WONT = 252  # 声明本端不启用某选项
WILL = 251  # 声明本端启用某选项
SB = 250    # 子协商开始
SE = 240    # 子协商结束

OPT_ECHO = 1  # 回显选项
OPT_SGA = 3   # 抑制继续进行（Suppress Go Ahead）

# 匹配 ANSI 彩色/光标控制序列，避免彩色提示符干扰正则匹配
ANSI_ESCAPE_RE = re.compile(r"\x1b(?:\[[0-9;?]*[a-zA-Z]|\][^\x07]*\x07|[()][A-Za-z0-9])")
# 认证失败关键词，用于快速失败避免死等超时
AUTH_FAIL_RE = re.compile(
    r"(?i)(login\s+incorrect|authentication\s+failed|incorrect\s+password|access\s+denied)"
)

# 高危命令黑名单（默认拦截，防止 AI 误操作导致设备变砖或失联）
DANGEROUS_COMMAND_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(^|[;&|\s])rm\s+-[^\n]*r[^\n]*\s+/(\*|\s|$)"), "Recursive delete on root filesystem '/'"),
    (re.compile(r"(^|[;&|\s])dd\s+[^\n]*of=/dev/(mtd|mmcblk|sd|hd|nvme|ubi)"), "Raw block/flash device write via dd"),
    (re.compile(r"(^|[;&|\s])(flashcp|flash_erase|flash_eraseall|nandwrite|ubiformat|mkfs\.[a-z0-9]+)\b"), "Flash/filesystem format or erase command"),
    (re.compile(r"(^|[;&|\s])mtd_debug\s+(write|erase)\b"), "Raw MTD flash write/erase"),
    (re.compile(r"(^|[;&|\s])(reboot|poweroff|halt|shutdown)\b"), "System reboot/poweroff command"),
]


class TelnetError(RuntimeError):
    """Telnet 通信基础异常。"""


class TelnetAuthError(TelnetError):
    """账号或密码认证失败异常。"""


class TelnetTimeoutError(TelnetError):
    """等待登录提示符或命令执行完成超时异常。"""


class DangerousCommandError(TelnetError):
    """触发高危命令安全拦截时抛出。"""


@dataclass
class CommandResult:
    """单次远端 Shell 命令执行结果。"""

    command: str
    stdout: str
    exit_code: int
    duration_sec: float


def check_dangerous_command(command: str) -> str | None:
    """检查命令是否命中高危操作规则；命中时返回拦截原因，否则返回 None。"""
    for pattern, reason in DANGEROUS_COMMAND_PATTERNS:
        if pattern.search(command):
            return reason
    return None


def strip_ansi(text: str) -> str:
    """移除字符串中的 ANSI 终端转义控制符。"""
    return ANSI_ESCAPE_RE.sub("", text)


class _IacParser:
    """有状态的 RFC 854 Telnet IAC 字节流解析与应答状态机。"""

    def __init__(self) -> None:
        self._state = "DATA"
        self._cmd = 0

    def feed(self, data: bytes) -> tuple[bytes, bytes]:
        """解析原始 Socket 字节流，返回 `(清洗后的文本字节, 需回发的协议协商字节)`。"""
        clean = bytearray()
        reply = bytearray()
        for b in data:
            if self._state == "DATA":
                if b == IAC:
                    self._state = "IAC"
                elif b != 0:  # 丢弃 NVT 协议中跟在 CR 后的 NUL 填充字节
                    clean.append(b)
            elif self._state == "IAC":
                if b == IAC:
                    clean.append(IAC)
                    self._state = "DATA"
                elif b in (DO, DONT, WILL, WONT):
                    self._cmd = b
                    self._state = "OPT"
                elif b == SB:
                    self._state = "SB"
                else:
                    # 两字节控制命令（NOP、DM、BRK 等）直接忽略
                    self._state = "DATA"
            elif self._state == "OPT":
                if self._cmd == DO:
                    # 统一拒绝服务端要求客户端启用的扩展选项（如 TTYPE、NAWS、LINEMODE）
                    reply.extend((IAC, WONT, b))
                elif self._cmd == WILL:
                    # 仅接受 SGA 与 ECHO，其余一律回复 DONT 保持会话简洁
                    if b in (OPT_SGA, OPT_ECHO):
                        reply.extend((IAC, DO, b))
                    else:
                        reply.extend((IAC, DONT, b))
                self._state = "DATA"
            elif self._state == "SB":
                if b == IAC:
                    self._state = "SB_IAC"
            elif self._state == "SB_IAC":
                if b == SE:
                    self._state = "DATA"
                elif b != IAC:
                    self._state = "SB"
        return bytes(clean), bytes(reply)


class TelnetClient:
    """面向嵌入式 Linux SoC 的同步纯 Socket Telnet 会话客户端。"""

    def __init__(self, host: str, config: TelnetConfig) -> None:
        self.host = host
        self.config = config
        self._sock: socket.socket | None = None
        self._iac = _IacParser()
        self._rx_buf = ""
        self._connected = False

    def __enter__(self) -> TelnetClient:
        self.connect()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    @property
    def is_connected(self) -> bool:
        """当前 Telnet 会话是否处于已登录连接状态。"""
        return self._connected and self._sock is not None

    def connect(self) -> str:
        """建立 TCP 连接并完成登录握手，返回登录过程回显文本。"""
        self.close()
        self._iac = _IacParser()
        self._rx_buf = ""

        try:
            sock = socket.create_connection(
                (self.host, self.config.port),
                timeout=self.config.connect_timeout,
            )
            sock.settimeout(0.2)
            self._sock = sock
        except OSError as exc:
            raise TelnetError(
                f"Failed to connect Telnet {self.host}:{self.config.port}: {exc}"
            ) from exc

        try:
            banner = self._login()
            self._connected = True
            return banner
        except Exception:
            self.close()
            raise

    def close(self) -> None:
        """关闭底层 TCP Socket 并复位会话状态。"""
        self._connected = False
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def _send_raw(self, data: bytes) -> None:
        if self._sock is None:
            raise TelnetError("Telnet socket is not connected.")
        self._sock.sendall(data)

    def _send_line(self, text: str) -> None:
        payload = (text + self.config.newline).encode(self.config.encoding, errors="replace")
        self._send_raw(payload)

    def _recv_some(self, timeout: float = 0.2) -> str:
        """接收一段数据，自动剥离 IAC 控制序列并回发协商响应。"""
        if self._sock is None:
            raise TelnetError("Telnet socket is not connected.")
        self._sock.settimeout(timeout)
        try:
            raw = self._sock.recv(4096)
        except socket.timeout:
            return ""
        except OSError as exc:
            raise TelnetError(f"Telnet read error from {self.host}: {exc}") from exc

        if not raw:
            raise TelnetError(f"Telnet connection closed by remote host {self.host}:{self.config.port}")

        clean, reply = self._iac.feed(raw)
        if reply:
            self._send_raw(reply)
        if not clean:
            return ""
        return clean.decode(self.config.encoding, errors="replace")

    def _drain(self, duration: float = 0.08) -> str:
        """短暂排空接收缓冲区中的残留提示符或欢迎横幅。"""
        deadline = time.monotonic() + duration
        collected: list[str] = []
        while time.monotonic() < deadline:
            remaining = max(0.01, deadline - time.monotonic())
            try:
                chunk = self._recv_some(timeout=min(0.05, remaining))
            except TelnetError:
                break
            if chunk:
                collected.append(chunk)
            else:
                break
        return "".join(collected)

    def _login(self) -> str:
        """自动处理免密、仅用户名、用户名+密码三种嵌入式 Telnet 登录流程。"""
        login_re = re.compile(self.config.login_prompt)
        pass_re = re.compile(self.config.password_prompt)
        shell_re = re.compile(self.config.shell_prompt)

        deadline = time.monotonic() + self.config.login_timeout
        transcript: list[str] = []
        buf = ""
        sent_user = 0
        sent_pass = 0
        nudged = False
        last_activity = time.monotonic()

        while time.monotonic() < deadline:
            chunk = self._recv_some(timeout=0.2)
            if chunk:
                transcript.append(chunk)
                buf += chunk
                last_activity = time.monotonic()

            clean_buf = strip_ansi(buf)
            # 仅匹配最后一个换行之后的当前活动行，避免欢迎横幅中以 '#' 结尾的整行误触发 Shell 提示符判断
            active_line = clean_buf.rsplit("\n", 1)[-1].lstrip("\r")

            if AUTH_FAIL_RE.search(clean_buf) and (sent_user > 0 or sent_pass > 0):
                raise TelnetAuthError(
                    f"Telnet authentication failed for {self.config.username}@{self.host}:{self.config.port}. "
                    f"Device output: {clean_buf.strip()[-200:]}"
                )

            if pass_re.search(active_line):
                if sent_pass >= 2:
                    raise TelnetAuthError(
                        f"Telnet password rejected repeatedly on {self.host}:{self.config.port}."
                    )
                if self.config.password is None:
                    raise TelnetAuthError(
                        f"Device {self.host} prompted for password, but no password is configured."
                    )
                self._send_line(self.config.password)
                sent_pass += 1
                buf = ""
                last_activity = time.monotonic()
                continue

            if login_re.search(active_line):
                if sent_user >= 2:
                    raise TelnetAuthError(
                        f"Telnet login rejected repeatedly for user '{self.config.username}' on {self.host}."
                    )
                if not self.config.username:
                    raise TelnetAuthError(
                        f"Device {self.host} prompted for username, but no username is configured."
                    )
                self._send_line(self.config.username)
                sent_user += 1
                buf = ""
                last_activity = time.monotonic()
                continue

            if shell_re.search(active_line):
                extra = self._drain(0.08)
                if extra:
                    transcript.append(extra)
                return strip_ansi("".join(transcript))

            # 部分嵌入式设备连接后需收到一个回车才会吐出 login/shell 提示符
            if not nudged and (time.monotonic() - last_activity) > 1.2:
                self._send_line("")
                nudged = True
                last_activity = time.monotonic()

        raise TelnetTimeoutError(
            f"Timed out waiting for Telnet login/shell prompt on {self.host}:{self.config.port} "
            f"after {self.config.login_timeout}s. Last output: {strip_ansi(buf)[-300:]!r}"
        )

    def exec_command(
        self,
        command: str,
        *,
        timeout: float | None = None,
        allow_dangerous: bool = False,
    ) -> CommandResult:
        """执行单条 Shell 命令，通过唯一前后标记精确提取 stdout 与退出码。"""
        if not self.is_connected:
            raise TelnetError("Telnet client is not connected. Call connect() first.")

        if not allow_dangerous:
            reason = check_dangerous_command(command)
            if reason:
                raise DangerousCommandError(
                    f"Blocked high-risk command ({reason}): {command!r}. "
                    "Pass allow_dangerous=True / --allow-dangerous only if you are certain."
                )

        effective_timeout = timeout if timeout is not None else self.config.command_timeout
        token = secrets.token_hex(6)
        start_marker = f"__SOC_S_{token}__"
        end_marker = f"__SOC_E_{token}__"

        # 利用 Shell 字符串拼接拆分字面量，确保终端回显的命令行中绝不会出现完整的起止标记
        s_expr = f'"__SOC_S_""{token}__"'
        e_expr = f'"__SOC_E_""{token}__:$_soc_rc"'
        wrapped = (
            f"echo {s_expr}; "
            f"{command}; "
            f"_soc_rc=$?; echo ''; echo {e_expr}"
        )

        # 发送前清空残留输出
        self._drain(0.03)

        t0 = time.monotonic()
        self._send_line(wrapped)

        end_re = re.compile(rf"{re.escape(end_marker)}:(\d+)(?:\r?\n|$)")
        start_re = re.compile(rf"{re.escape(start_marker)}\r?\n")

        buf = ""
        deadline = t0 + effective_timeout
        exit_code: int | None = None
        end_match: re.Match[str] | None = None

        while time.monotonic() < deadline:
            remaining = max(0.05, deadline - time.monotonic())
            chunk = self._recv_some(timeout=min(0.25, remaining))
            if chunk:
                buf += chunk
                m = end_re.search(buf)
                if m:
                    end_match = m
                    exit_code = int(m.group(1))
                    break

        if exit_code is None or end_match is None:
            # 命令超时后尝试发送 Ctrl-C 恢复远端 Shell 状态
            try:
                self._send_raw(b"\x03")
                self._drain(0.15)
            except TelnetError:
                pass
            raise TelnetTimeoutError(
                f"Command timed out after {effective_timeout}s on {self.host}: {command!r}. "
                f"Partial output: {strip_ansi(buf)[-400:]!r}"
            )

        # 排空命令结束后的尾部 Shell 提示符
        self._drain(0.05)

        duration = time.monotonic() - t0
        raw_segment = buf[: end_match.start()]
        s_match = start_re.search(raw_segment)
        if s_match:
            output = raw_segment[s_match.end() :]
        else:
            idx = raw_segment.find(start_marker)
            output = raw_segment[idx + len(start_marker) :] if idx != -1 else raw_segment

        output = strip_ansi(output).replace("\r\n", "\n").replace("\r", "\n")
        # 去掉我们在结束标记前主动插入的一个 `echo ''` 空行
        if output.endswith("\n"):
            output = output[:-1]

        return CommandResult(
            command=command,
            stdout=output,
            exit_code=exit_code,
            duration_sec=round(duration, 3),
        )
