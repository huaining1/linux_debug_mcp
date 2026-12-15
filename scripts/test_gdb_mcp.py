"""一键手工自测脚本：通过真实 MCP stdio 客户端驱动 `soc-gdb-mcp` 完成冒烟测试或真机 GDB 闭环调试。

用法示例：
  1) 冒烟自测（列出工具、查设备、真机扫描、检查 gdbserver 状态）：
     python scripts/test_gdb_mcp.py --device gx3201h-dev --smoke

  2) 真机交叉 GDB 闭环测试（自动推/拉起 gdbserver -> 下断点 -> continue -> 单步 -> 查堆栈变量 -> 释放）：
     python scripts/test_gdb_mcp.py --device gx3201h-dev --symbol /home/dev/hello_dbg --remote /tmp/hello_dbg --break main
"""

from __future__ import annotations

import argparse
import json
import sys

import anyio
from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client


def _print_json(title: str, raw_text: str) -> dict:
    print(f"\n=== {title} ===")
    try:
        data = json.loads(raw_text)
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return data
    except json.JSONDecodeError:
        print(raw_text)
        return {}


async def _run(args: argparse.Namespace) -> int:
    server_args = ["-m", "soc_tools.mcp.gdb_server"]
    if args.config:
        server_args.extend(["--config", args.config])

    params = StdioServerParameters(command=sys.executable, args=server_args)
    async with stdio_client(params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()
            tools = await session.list_tools()
            print(f"已连接 soc-gdb-mcp，共注册 {len(tools.tools)} 个工具:")
            print(" ", ", ".join(t.name for t in tools.tools))

            # 1. 查看已配置设备
            r_list = await session.call_tool("soc_list_devices", {})
            _print_json("1) soc_list_devices", r_list.content[0].text)

            if args.smoke:
                # 2. 扫描局域网（或指定网段）
                scan_params: dict = {"probe_login": args.probe}
                if args.subnet:
                    scan_params["subnet"] = args.subnet
                r_scan = await session.call_tool("soc_scan_devices", scan_params)
                _print_json("2) soc_scan_devices", r_scan.content[0].text)

                # 3. 尝试启动会话，验证 gdbserver/工具链就绪检查
                r_start = await session.call_tool(
                    "gdb_session_start",
                    {
                        "device": args.device,
                        "mode": "launch",
                        "remote_binary": args.remote,
                    },
                )
                start_data = _print_json("3) gdb_session_start 预检查", r_start.content[0].text)
                if start_data.get("ok") and start_data.get("session", {}).get("session_id"):
                    sid = start_data["session"]["session_id"]
                    r_stop = await session.call_tool("gdb_session_stop", {"session_id": sid})
                    _print_json("4) gdb_session_stop 清理", r_stop.content[0].text)
                return 0

            # 真机交叉 GDB 闭环模式
            start_payload: dict = {
                "device": args.device,
                "mode": args.mode,
                "symbol_file": args.symbol,
                "remote_binary": args.remote if args.mode == "launch" else None,
                "process_name": args.process_name if args.mode == "attach" else None,
                "core_file": args.core_file if args.mode == "coredump" else None,
            }
            start_payload = {k: v for k, v in start_payload.items() if v is not None}

            r_start = await session.call_tool("gdb_session_start", start_payload)
            start_data = _print_json("1) gdb_session_start", r_start.content[0].text)
            if not start_data.get("ok"):
                return 1
            sid = start_data["session"]["session_id"]

            try:
                if args.mode != "coredump" and args.break_loc:
                    r_bp = await session.call_tool(
                        "gdb_breakpoint",
                        {"session_id": sid, "action": "add", "location": args.break_loc},
                    )
                    _print_json(f"2) gdb_breakpoint ({args.break_loc})", r_bp.content[0].text)

                    r_cont = await session.call_tool(
                        "gdb_exec",
                        {"session_id": sid, "action": "continue", "timeout": args.timeout},
                    )
                    _print_json("3) gdb_exec (continue)", r_cont.content[0].text)

                    if args.steps > 0:
                        for idx in range(args.steps):
                            r_next = await session.call_tool(
                                "gdb_exec",
                                {"session_id": sid, "action": "next", "timeout": args.timeout},
                            )
                            _print_json(f"3.{idx + 1}) gdb_exec (next)", r_next.content[0].text)

                r_sum = await session.call_tool("gdb_inspect", {"session_id": sid, "what": "summary"})
                _print_json("4) gdb_inspect (summary)", r_sum.content[0].text)

                r_thr = await session.call_tool("gdb_threads", {"session_id": sid})
                _print_json("5) gdb_threads", r_thr.content[0].text)

                r_out = await session.call_tool("gdb_target_output", {"session_id": sid})
                _print_json("6) gdb_target_output", r_out.content[0].text)
            finally:
                r_stop = await session.call_tool("gdb_session_stop", {"session_id": sid})
                _print_json("7) gdb_session_stop", r_stop.content[0].text)

    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="手工通过真实 MCP stdio 客户端测试 soc-gdb-mcp。")
    parser.add_argument("-c", "--config", default="devices.yaml", help="devices.yaml 路径（默认 devices.yaml）")
    parser.add_argument("--device", default="gx3201h-dev", help="目标设备别名或直接 IP（默认 gx3201h-dev）")
    parser.add_argument("--smoke", action="store_true", help="运行冒烟自测（列出工具、扫描、预检查）")
    parser.add_argument("--subnet", help="冒烟扫描时指定网段（如 192.168.1.105/32）")
    parser.add_argument("--probe", action="store_true", help="冒烟扫描时启用 --probe 探测内核与架构")
    parser.add_argument("--mode", choices=["launch", "attach", "coredump"], default="launch", help="GDB 调试模式")
    parser.add_argument("--symbol", help="宿主机/编译机带 -g 调试符号的 ELF 文件路径")
    parser.add_argument("--remote", default="/bin/busybox", help="板端可执行文件路径（launch 模式）")
    parser.add_argument("--process-name", help="板端运行中进程名（attach 模式）")
    parser.add_argument("--core-file", help="CoreDump 路径（coredump 模式）")
    parser.add_argument("--break", dest="break_loc", default="main", help="断点位置（默认 main）")
    parser.add_argument("--steps", type=int, default=1, help="命中断点后执行几次 next 单步（默认 1）")
    parser.add_argument("--timeout", type=float, default=15.0, help="单次 continue/next 超时秒数")
    args = parser.parse_args()
    return anyio.run(_run, args)


if __name__ == "__main__":
    raise SystemExit(main())
