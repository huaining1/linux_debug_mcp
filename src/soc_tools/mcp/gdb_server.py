"""`soc-gdb-mcp`：跨平台、Agent 无关的 Linux SoC GDB 闭环调试标准 MCP 服务端。

兼容 DeepSeek Harness (`dsh`)、VS Code 内置 AI (Copilot)、Hermes Agent、Claude Code、Cursor 等所有标准 MCP 客户端。
支持两种传输方式：
- `stdio`（默认，本地客户端直接拉起进程通信）
- `streamable-http`（可部署在局域网 Linux 编译机上供多台 Windows 客户端远程连接）
"""

from __future__ import annotations

import argparse
import atexit
import json
import logging
import sys
from typing import Any, Literal

from soc_tools import __version__
from soc_tools.core.config import (
    ConfigError,
    is_ipv4_address,
    load_config,
    load_config_or_empty,
    save_device_entry,
)
from soc_tools.core.gdb_session import GdbSessionError, GdbSessionManager
from soc_tools.core.scanner import ScanError, scan_telnet_devices

# 兼容官方 mcp 2.x（MCPServer）与 mcp 1.x（FastMCP）两代 Python SDK
try:
    from mcp.server.mcpserver import MCPServer as _BaseMcpServer

    _MCP_API_VERSION = 2
except ImportError:
    from mcp.server.fastmcp import FastMCP as _BaseMcpServer  # type: ignore[no-redef]

    _MCP_API_VERSION = 1

# 关键约定：stdio 模式下 stdout 专用于 JSON-RPC 协议帧，全部日志必须严格输出到 stderr
logging.basicConfig(
    level=logging.INFO,
    stream=sys.stderr,
    format="[soc-gdb-mcp] %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)


def create_server(config_path: str | None = None) -> tuple[Any, GdbSessionManager]:
    """创建 MCP 服务实例并注册高内聚的设备发现、免手改配置及 GDB 调试工具。"""
    manager = GdbSessionManager()
    # 服务端退出时自动清理所有未关闭的交叉 GDB 进程及板端 gdbserver
    atexit.register(manager.stop_all)

    server = _BaseMcpServer(
        name="soc-gdb-mcp",
        instructions=(
            "Linux SoC 用户态 C/C++ GDB 闭环调试 MCP 服务端。"
            "可先调用 soc_list_devices 查看已配置设备，或调用 soc_scan_devices 扫描本机局域网内开放 Telnet 的板卡 IP；"
            "用户直接报出设备 IP 时无需手改 YAML，可直接传给 gdb_session_start（或用 soc_save_device 自动保存）；"
            "调试结束后务必调用 gdb_session_stop 释放板端 gdbserver 资源。"
        ),
    )

    def _json_err(exc: Exception) -> str:
        return json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False, indent=2)

    def _json_ok(data: Any) -> str:
        return json.dumps(data, ensure_ascii=False, indent=2)

    @server.tool()
    def soc_list_devices(config: str | None = None) -> str:
        """列出已配置的 Linux SoC 设备摘要（自动隐藏密码）、芯片模板及当前活跃的 GDB 调试会话。"""
        try:
            cfg = load_config_or_empty(config or config_path)
            return _json_ok(
                {
                    "ok": True,
                    "config_path": str(cfg.config_path) if cfg.config_path else None,
                    "default_device": cfg.default_device,
                    "profiles": list(cfg.profiles.keys()),
                    "devices": [d.public_summary() for d in cfg.list_devices()],
                    "active_gdb_sessions": manager.list_sessions(),
                }
            )
        except Exception as exc:
            return _json_err(exc)

    @server.tool()
    def soc_scan_devices(
        subnet: str | None = None,
        all_interfaces: bool = False,
        port: int = 23,
        probe_login: bool = False,
        sync_ips: bool = False,
        username: str | None = None,
        password: str | None = None,
        config: str | None = None,
    ) -> str:
        """扫描本机局域网网段内开放 Telnet 端口的设备 IP、ARP MAC 地址及欢迎 Banner，支持按 MAC 识别 DHCP 换 IP 并可选自动同步回写。"""
        try:
            cfg = load_config_or_empty(config or config_path)
            res = scan_telnet_devices(
                config=cfg if cfg.devices or cfg.profiles or cfg.credentials_pool else None,
                subnet=subnet,
                all_interfaces=all_interfaces,
                port=port,
                probe_login=probe_login,
                sync_ips=sync_ips,
                username=username,
                password=password,
            )
            return _json_ok(res)
        except (ConfigError, ScanError, Exception) as exc:
            return _json_err(exc)

    @server.tool()
    def soc_save_device(
        alias: str,
        ip: str | None = None,
        mac: str | None = None,
        profile: str | None = None,
        username: str | None = None,
        password: str | None = None,
        telnet_port: int | None = None,
        description: str | None = None,
        set_default: bool = False,
        config: str | None = None,
    ) -> str:
        """以编程方式新增或更新 devices.yaml 中的设备 IP/MAC/模板/凭据（免用户手工编辑配置文件）。"""
        try:
            path, summary = save_device_entry(
                alias,
                config_path=config or config_path,
                ip=ip,
                mac=mac,
                profile=profile,
                description=description,
                username=username,
                password=password,
                telnet_port=telnet_port,
                set_default=set_default,
            )
            return _json_ok({"ok": True, "config_path": str(path), "device": summary})
        except Exception as exc:
            return _json_err(exc)

    @server.tool()
    def gdb_session_start(
        device: str | None = None,
        mode: Literal["launch", "attach", "coredump"] = "launch",
        symbol_file: str | None = None,
        remote_binary: str | None = None,
        remote_args: list[str] | None = None,
        pid: int | None = None,
        process_name: str | None = None,
        core_file: str | None = None,
        pull_core_from_board: bool = False,
        gdbserver_port: int | None = None,
        kill_existing_gdbserver: bool = True,
        extra_init_commands: list[str] | None = None,
        ip: str | None = None,
        profile: str | None = None,
        username: str | None = None,
        password: str | None = None,
        telnet_port: int | None = None,
        config: str | None = None,
    ) -> str:
        """启动一个持久化的交叉 GDB 调试会话（支持设备别名，或直接传 IP + profile/username/password 免改配置）。

        支持三种模式：
        - launch   ：在板端拉起 gdbserver 并启动 remote_binary（可带 remote_args）
        - attach   ：按 pid 或 process_name 挂载到板端运行中进程
        - coredump ：离线分析 core_file（设置 pull_core_from_board=True 可先通过 TFTP 从板端拉回）

        若板端缺少 gdbserver 且配置了 gdb.gdbserver_local_path，将自动通过 TFTP 推送到 /tmp/gdbserver。
        建议传入未 strip（带 -g 调试符号）的 symbol_file 以便解析源码行号和局部变量。
        """
        try:
            if is_ipv4_address(device) or (not device and is_ipv4_address(ip)):
                cfg = load_config_or_empty(config or config_path)
            else:
                cfg = load_config(config or config_path)
            resolved = cfg.resolve_device(
                device,
                ip=ip,
                profile=profile,
                username=username,
                password=password,
                telnet_port=telnet_port,
            )
            res = manager.start_session(
                resolved,
                mode=mode,
                symbol_file=symbol_file,
                remote_binary=remote_binary,
                remote_args=remote_args,
                pid=pid,
                process_name=process_name,
                core_file=core_file,
                gdbserver_port=gdbserver_port,
                kill_existing_gdbserver=kill_existing_gdbserver,
                pull_core_from_board=pull_core_from_board,
                extra_init_commands=extra_init_commands,
            )
            return _json_ok(res)
        except (ConfigError, GdbSessionError, Exception) as exc:
            return _json_err(exc)

    @server.tool()
    def gdb_breakpoint(
        session_id: str,
        action: Literal["add", "delete", "list", "enable", "disable", "watch"] = "list",
        location: str | None = None,
        breakpoint_id: int | None = None,
        condition: str | None = None,
        ignore_count: int | None = None,
    ) -> str:
        """管理活动 GDB 会话中的断点与观察点（支持 add/delete/list/enable/disable/watch 及条件断点）。"""
        try:
            sess = manager.get(session_id)
            return _json_ok(
                sess.manage_breakpoint(
                    action,
                    location=location,
                    breakpoint_id=breakpoint_id,
                    condition=condition,
                    ignore_count=ignore_count,
                )
            )
        except Exception as exc:
            return _json_err(exc)

    @server.tool()
    def gdb_exec(
        session_id: str,
        action: Literal["continue", "next", "step", "finish", "interrupt", "until"] = "continue",
        location: str | None = None,
        timeout: float = 15.0,
    ) -> str:
        """控制板端程序运行（continue/next/step/finish/until/interrupt），内置超时自动中断保护防止死锁。"""
        try:
            sess = manager.get(session_id)
            clamped_timeout = max(1.0, min(timeout, 120.0))
            return _json_ok(sess.exec_control(action, location=location, timeout=clamped_timeout))
        except Exception as exc:
            return _json_err(exc)

    @server.tool()
    def gdb_inspect(
        session_id: str,
        what: Literal["backtrace", "locals", "args", "eval", "registers", "memory", "source", "summary"] = "summary",
        expression: str | None = None,
        frame: int = 0,
        max_frames: int = 25,
        address: str | None = None,
        count: int = 64,
    ) -> str:
        """检查停靠状态：summary(堆栈+局部变量总览)、backtrace、locals、args、eval、registers、memory、source。"""
        try:
            sess = manager.get(session_id)
            return _json_ok(
                sess.inspect(
                    what,
                    expression=expression,
                    frame=frame,
                    max_frames=max_frames,
                    address=address,
                    count=count,
                )
            )
        except Exception as exc:
            return _json_err(exc)

    @server.tool()
    def gdb_threads(session_id: str, select_thread_id: int | None = None) -> str:
        """列出目标进程全部线程状态与栈顶，可选传入 select_thread_id 切换当前线程。"""
        try:
            sess = manager.get(session_id)
            return _json_ok(sess.threads(select_thread_id=select_thread_id))
        except Exception as exc:
            return _json_err(exc)

    @server.tool()
    def gdb_target_output(session_id: str, max_bytes: int = 8192) -> str:
        """增量读取被调试程序在板端产生的 stdout/stderr 运行日志。"""
        try:
            sess = manager.get(session_id)
            return _json_ok(sess.read_target_output(max_bytes=max(256, min(max_bytes, 32768))))
        except Exception as exc:
            return _json_err(exc)

    @server.tool()
    def gdb_command(session_id: str, command: str, timeout: float = 20.0) -> str:
        """兜底执行任意原生 GDB 控制台命令（用于高级内存/符号/反汇编诊断）。"""
        try:
            sess = manager.get(session_id)
            return _json_ok(sess.send_console(command, timeout=max(1.0, min(timeout, 60.0))))
        except Exception as exc:
            return _json_err(exc)

    @server.tool()
    def gdb_session_stop(session_id: str) -> str:
        """关闭指定 GDB 会话并清理板端残留 gdbserver 进程及临时日志文件。"""
        try:
            return _json_ok(manager.stop_session(session_id))
        except Exception as exc:
            return _json_err(exc)

    return server, manager


def main(argv: list[str] | None = None) -> int:
    """MCP 服务端命令行入口，支持 stdio 与 streamable-http 两种模式。"""
    parser = argparse.ArgumentParser(
        prog="soc-gdb-mcp",
        description="Linux SoC GDB 闭环调试标准 MCP 服务端。",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("-c", "--config", help="指定 devices.yaml 路径（也可通过环境变量 SOC_TOOLS_CONFIG 指定）")
    parser.add_argument(
        "--transport",
        choices=["stdio", "streamable-http"],
        default="stdio",
        help="MCP 传输协议（默认 stdio）",
    )
    parser.add_argument("--host", default="127.0.0.1", help="streamable-http 模式监听地址")
    parser.add_argument("--port", type=int, default=8765, help="streamable-http 模式监听端口")
    parser.add_argument("--path", default="/mcp", help="streamable-http 模式路由路径")
    args = parser.parse_args(argv)

    server, _manager = create_server(config_path=args.config)
    logger.info("Starting soc-gdb-mcp v%s (transport=%s, mcp_api=v%d)", __version__, args.transport, _MCP_API_VERSION)

    if args.transport == "stdio":
        server.run(transport="stdio")
    else:
        if _MCP_API_VERSION >= 2:
            server.run(
                transport="streamable-http",
                host=args.host,
                port=args.port,
                streamable_http_path=args.path,
            )
        else:
            server.settings.host = args.host
            server.settings.port = args.port
            server.settings.streamable_http_path = args.path
            server.run(transport="streamable-http")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
