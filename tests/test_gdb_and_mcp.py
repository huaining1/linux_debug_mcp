"""GDB/MI2 解析器、跨后端启动命令、Mock GDB 会话与标准 MCP stdio 协议测试。"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from soc_tools.core.config import GdbBackendConfig, ResolvedDevice
from soc_tools.core.gdb_session import (
    GdbSessionManager,
    build_gdb_launch_command,
    parse_mi_line,
    windows_to_wsl_path,
)
from soc_tools.mcp.gdb_server import create_server


def test_mi2_parser_records() -> None:
    """验证 MI2 结果记录、异步停靠事件及控制台转义字符串解析。"""
    r1 = parse_mi_line(
        '12^done,stack=[frame={level="0",func="foo",file="a.c",line="10"},frame={level="1",func="main"}]'
    )
    assert r1.record_type == "result"
    assert r1.token == 12
    assert r1.klass == "done"
    assert len(r1.payload["stack"]) == 2
    assert r1.payload["stack"][0]["func"] == "foo"

    r2 = parse_mi_line('*stopped,reason="signal-received",signal-name="SIGSEGV",thread-id="1"')
    assert r2.record_type == "exec"
    assert r2.klass == "stopped"
    assert r2.payload["signal-name"] == "SIGSEGV"

    r3 = parse_mi_line('~"line 1\\nline 2\\n"')
    assert r3.record_type == "console"
    assert r3.payload == "line 1\nline 2\n"


def test_backend_command_builders() -> None:
    """验证 WSL 路径转换以及 wsl / ssh（含 -R 反向隧道）启动命令构造。"""
    assert windows_to_wsl_path(r"E:\work\app.elf") == "/mnt/e/work/app.elf"
    assert windows_to_wsl_path("/home/dev/app.elf") == "/home/dev/app.elf"

    wsl_cmd = build_gdb_launch_command(
        GdbBackendConfig(backend="wsl", wsl_distro="Ubuntu", gdb_path="arm-linux-gdb", mi_version="mi2")
    )
    assert wsl_cmd == ["wsl", "-d", "Ubuntu", "--", "arm-linux-gdb", "--interpreter=mi2", "--quiet"]

    ssh_cmd = build_gdb_launch_command(
        GdbBackendConfig(backend="ssh", ssh_host="dev@10.0.0.5", gdb_path="csky-linux-gdb", mi_version="mi2"),
        reverse_tunnel=(31000, "192.168.1.102", 2345),
    )
    assert "-R" in ssh_cmd
    assert "127.0.0.1:31000:192.168.1.102:2345" in ssh_cmd
    assert "csky-linux-gdb --interpreter=mi2 --quiet" in ssh_cmd[-1]


def test_live_gdb_session_and_auto_interrupt(tmp_path: Path, monkeypatch) -> None:
    """端到端测试 GDB/MI2 断点、继续、堆栈/变量/寄存器/线程查询及死循环超时自动中断。"""
    mock_script = Path(__file__).parent / "mock_gdb_mi2.py"

    def _mock_build_cmd(gdb_cfg, *, reverse_tunnel=None):
        return [sys.executable, "-u", str(mock_script)]

    monkeypatch.setattr("soc_tools.core.gdb_session.build_gdb_launch_command", _mock_build_cmd)

    device = ResolvedDevice(
        name="t113-mock",
        ip="127.0.0.1",
        arch="armv7-a",
        gdb=GdbBackendConfig(backend="local", gdb_path="mock-gdb", mi_version="mi2"),
    )

    fake_core = tmp_path / "core.1234"
    fake_core.write_bytes(b"CORE")
    mgr = GdbSessionManager()
    started = mgr.start_session(
        device,
        mode="coredump",
        symbol_file=str(tmp_path / "app.elf"),
        core_file=str(fake_core),
    )
    assert started["ok"]
    sid = started["session"]["session_id"]

    try:
        sess = mgr.get(sid)
        bp = sess.manage_breakpoint("add", location="src/app.c:42")
        assert bp["ok"]
        assert bp["breakpoint"]["number"] == "1"

        cont = sess.exec_control("continue", timeout=3.0)
        assert cont["ok"]
        assert not cont["timed_out"]
        assert cont["stop"]["reason"] == "breakpoint-hit"

        summary = sess.inspect("summary")
        assert summary["backtrace"][0]["func"] == "process_frame"
        assert summary["locals"][0]["name"] == "count"

        ev = sess.inspect("eval", expression="count * 6")
        assert ev["value"] == "42"

        regs = sess.inspect("registers")
        assert regs["registers"]["pc"] == "0x10510"

        thr = sess.threads()
        assert thr["current_thread_id"] == "1"

        # 触发目标死循环，验证超时后自动下发 -exec-interrupt 并返回停靠状态
        sess.send_console("hang-on-continue")
        hung = sess.exec_control("continue", timeout=0.5)
        assert hung["timed_out"] is True
        assert hung["auto_interrupted"] is True
        assert hung["state"] == "stopped"
        assert hung["stop"]["signal-name"] == "SIGINT"
    finally:
        stopped = mgr.stop_session(sid)
        assert stopped["ok"]
        assert mgr.list_sessions() == []


def test_mcp_server_registers_all_tools(tmp_path: Path) -> None:
    """验证 MCP 服务端完整注册 9 个核心调试工具并可执行 soc_list_devices。"""
    cfg_file = tmp_path / "devices.yaml"
    cfg_file.write_text(
        "default_device: t113-dev\ndevices:\n  t113-dev:\n    ip: 192.168.1.100\n    arch: armv7-a\n",
        encoding="utf-8",
    )
    server, _mgr = create_server(config_path=str(cfg_file))

    tool_mgr = getattr(server, "_tool_manager", None)
    assert tool_mgr is not None
    tools = tool_mgr.list_tools()
    tool_names = {t.name for t in tools}
    expected = {
        "soc_list_devices",
        "soc_scan_devices",
        "soc_save_device",
        "gdb_session_start",
        "gdb_breakpoint",
        "gdb_exec",
        "gdb_inspect",
        "gdb_threads",
        "gdb_target_output",
        "gdb_command",
        "gdb_session_stop",
    }
    assert expected.issubset(tool_names)

    list_tool = next(t for t in tools if t.name == "soc_list_devices")
    raw_out = list_tool.fn()
    parsed = json.loads(raw_out)
    assert parsed["ok"] is True
    assert parsed["devices"][0]["name"] == "t113-dev"


def test_mcp_stdio_protocol_handshake_and_call(tmp_path: Path) -> None:
    """拉起真实 `soc-gdb-mcp` 子进程，通过标准 MCP stdio 客户端验证握手、发现与工具调用。"""
    import anyio
    from mcp import ClientSession
    from mcp.client.stdio import StdioServerParameters, stdio_client

    cfg_file = tmp_path / "devices.yaml"
    cfg_file.write_text(
        "default_device: gx3201h-lab\ndevices:\n  gx3201h-lab:\n    ip: 192.168.1.102\n    arch: csky-ck610\n",
        encoding="utf-8",
    )

    async def _run() -> None:
        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "soc_tools.mcp.gdb_server", "--config", str(cfg_file)],
        )
        async with stdio_client(params) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                await session.initialize()
                tools_resp = await session.list_tools()
                names = {t.name for t in tools_resp.tools}
                assert "soc_list_devices" in names
                assert "soc_scan_devices" in names
                assert "soc_save_device" in names
                assert "gdb_session_start" in names
                assert "gdb_exec" in names
                assert len(names) == 11

                call_resp = await session.call_tool("soc_list_devices", {})
                assert call_resp.content
                text = call_resp.content[0].text
                payload = json.loads(text)
                assert payload["ok"] is True
                assert payload["devices"][0]["name"] == "gx3201h-lab"
                assert payload["devices"][0]["arch"] == "csky-ck610"

    anyio.run(_run)
