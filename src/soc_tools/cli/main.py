"""`soc-tftp` 命令行工具：面向人工终端与任意 AI Agent 通用的 Linux SoC TFTP/Telnet 自动化工具。

提供子命令：
- `devices`  ：列举已配置设备（自动隐藏密码）
- `ping`     ：测试 Telnet 连通与登录
- `doctor`   ：全面体检本机出口网卡、UDP 绑定、板端 BusyBox 工具与 `/tmp` 剩余空间
- `exec`     ：在板端执行 Shell 命令并准确返回退出码（内置高危命令拦截）
- `push`     ：电脑（或 `ssh://` 远端）通过临时 TFTP 推送文件到板端并校验 MD5
- `pull`     ：从板端拉回文件（省略本地目标路径时默认保存到当前目录）
- `update`   ：针对可执行程序、`.so` 动态库与配置文件的安全原子更新与启停服务
- `rollback` ：一键从 `.bak` 备份原子回滚
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from soc_tools import __version__
from soc_tools.core.config import ConfigError, load_config
from soc_tools.core.deployer import DeployError, SocDeployer
from soc_tools.core.telnet_client import TelnetError
from soc_tools.core.tftp_server import TftpServerError


def _emit(payload: Any, *, as_json: bool) -> None:
    """按终端文本或结构化 JSON 格式输出结果。"""
    if as_json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return
    if isinstance(payload, dict):
        for k, v in payload.items():
            if isinstance(v, (dict, list)):
                print(f"{k}:")
                print(json.dumps(v, ensure_ascii=False, indent=2))
            else:
                print(f"{k}: {v}")
    elif isinstance(payload, list):
        for item in payload:
            print(json.dumps(item, ensure_ascii=False))
    else:
        print(payload)


def _add_tftp_override_args(parser: argparse.ArgumentParser) -> None:
    """为涉及 TFTP 传输的子命令挂载通用的临时覆盖参数。"""
    parser.add_argument("--host-ip", help="手动覆盖通告给板子的本机网卡 IP（默认自动探测）")
    parser.add_argument("--port", type=int, help="覆盖 TFTP UDP 端口（0=自动分配空闲高端口，69=默认端口）")
    parser.add_argument(
        "--external-tftp-dir",
        help="改用本机已运行的外部 TFTP Server 根目录（替代内置临时 TFTP 服务）",
    )
    parser.add_argument("--no-verify", action="store_true", help="跳过传输后的 MD5/字节数完整性校验")


def build_parser() -> argparse.ArgumentParser:
    """构建 `soc-tftp` 命令行参数解析器。"""
    parser = argparse.ArgumentParser(
        prog="soc-tftp",
        description="Linux SoC 自动 TFTP 传输、安全原子更新、回滚与 Telnet 运维命令行工具。",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("-c", "--config", help="指定 devices.yaml 配置文件路径（也可设置环境变量 SOC_TOOLS_CONFIG）")
    parser.add_argument("--json", action="store_true", dest="as_json", help="输出结构化 JSON（推荐 AI Agent 使用）")

    sub = parser.add_subparsers(dest="subcommand", required=True)

    # devices：列出设备清单
    sub.add_parser("devices", help="列出所有已配置的 SoC 设备及芯片模板")

    # ping：连通性探测
    p_ping = sub.add_parser("ping", help="测试指定设备的 Telnet 网络连通与登录握手")
    p_ping.add_argument("device", nargs="?", help="设备别名（省略时使用 default_device）")

    # doctor：环境自检
    p_doc = sub.add_parser("doctor", help="体检本机网卡 IP、UDP 端口绑定、Telnet 登录及板端工具链状态")
    p_doc.add_argument("device", nargs="?", help="设备别名（省略时使用 default_device）")

    # exec：远端命令执行
    p_exec = sub.add_parser("exec", help="通过 Telnet 在板端执行单条 Shell 命令")
    p_exec.add_argument("device", help="设备别名")
    p_exec.add_argument("command", help="要在板端执行的 Shell 命令字符串")
    p_exec.add_argument("--timeout", type=float, help="命令执行超时秒数")
    p_exec.add_argument(
        "--allow-dangerous",
        action="store_true",
        help="显式放行高危命令拦截（如 reboot、原始 Flash 写入等，谨慎使用）",
    )

    # push：下发文件到板端
    p_push = sub.add_parser("push", help="通过 TFTP 将本地或 ssh:// 远程文件推送到板端")
    p_push.add_argument("device", help="设备别名")
    p_push.add_argument("local_file", help="本地文件路径，或 ssh://user@host/abs/path")
    p_push.add_argument("remote_path", help="板端目标绝对路径（以 '/' 结尾时自动沿用源文件名）")
    p_push.add_argument("--force-path", action="store_true", help="允许写入 allowed_write_prefixes 白名单之外的路径")
    _add_tftp_override_args(p_push)

    # pull：从板端拉回文件
    p_pull = sub.add_parser("pull", help="通过 TFTP 将板端文件拉回到本地")
    p_pull.add_argument("device", help="设备别名")
    p_pull.add_argument("remote_path", help="板端源绝对路径")
    p_pull.add_argument(
        "local_dest",
        nargs="?",
        default=".",
        help="本地保存路径或目录（默认保存到当前目录 '.'）",
    )
    _add_tftp_override_args(p_pull)

    # update：安全原子更新
    p_upd = sub.add_parser(
        "update",
        help="安全原子更新可执行文件、.so 动态库或配置文件（含暂存、MD5 校验、.bak 备份与原子 rename）",
    )
    p_upd.add_argument("device", help="设备别名")
    p_upd.add_argument("local_file", help="本地文件路径，或 ssh://user@host/abs/path")
    p_upd.add_argument("remote_path", help="板端目标绝对路径（以 '/' 结尾时自动沿用源文件名）")
    p_upd.add_argument(
        "--type",
        dest="artifact_type",
        choices=["auto", "bin", "so", "conf"],
        default="auto",
        help="产物类型（默认 auto，根据 ELF 魔数与扩展名自动判断）",
    )
    p_upd.add_argument("--stop-cmd", help="替换前执行的停服命令（如 'killall myapp'）")
    p_upd.add_argument("--start-cmd", help="替换后执行的启动命令")
    p_upd.add_argument("--wait", type=float, default=1.5, help="启动命令执行后的等待秒数（默认 1.5s）")
    p_upd.add_argument("--no-backup", action="store_true", help="跳过生成 <remote_path>.bak 备份")
    p_upd.add_argument("--fix-crlf", action="store_true", default=None, help="强制为配置文件执行 CRLF -> LF 转换")
    p_upd.add_argument("--no-fix-crlf", action="store_false", dest="fix_crlf", help="禁用配置文件 CRLF 自动转换")
    p_upd.add_argument("--force-path", action="store_true", help="允许写入白名单之外的路径")
    _add_tftp_override_args(p_upd)

    # rollback：一键回滚
    p_rb = sub.add_parser("rollback", help="从 <remote_path>.bak 备份文件原子回滚恢复旧版")
    p_rb.add_argument("device", help="设备别名")
    p_rb.add_argument("remote_path", help="板端目标绝对路径")
    p_rb.add_argument("--stop-cmd", help="回滚前执行的停服命令")
    p_rb.add_argument("--start-cmd", help="回滚后执行的启动命令")
    p_rb.add_argument("--force-path", action="store_true", help="允许回滚白名单之外的路径")

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI 主入口函数，返回标准 POSIX 进程退出码。"""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        cfg = load_config(args.config)

        if args.subcommand == "devices":
            payload = {
                "config_path": str(cfg.config_path),
                "default_device": cfg.default_device,
                "devices": [d.public_summary() for d in cfg.list_devices()],
            }
            _emit(payload, as_json=args.as_json)
            return 0

        device = cfg.resolve_device(getattr(args, "device", None))
        deployer = SocDeployer(device)

        if args.subcommand == "ping":
            _emit(deployer.ping(), as_json=args.as_json)
            return 0

        if args.subcommand == "doctor":
            _emit(deployer.doctor(), as_json=args.as_json)
            return 0

        if args.subcommand == "exec":
            res = deployer.exec(
                args.command,
                timeout=args.timeout,
                allow_dangerous=args.allow_dangerous,
            )
            if args.as_json:
                _emit(
                    {
                        "device": device.name,
                        "command": res.command,
                        "exit_code": res.exit_code,
                        "duration_sec": res.duration_sec,
                        "stdout": res.stdout,
                    },
                    as_json=True,
                )
            else:
                if res.stdout:
                    print(res.stdout)
                if res.exit_code != 0:
                    print(f"[exit_code={res.exit_code}]", file=sys.stderr)
            return 0 if res.exit_code == 0 else res.exit_code

        if args.subcommand == "push":
            res = deployer.push(
                args.local_file,
                args.remote_path,
                verify=False if args.no_verify else None,
                host_ip=args.host_ip,
                port=args.port,
                external_tftp_dir=args.external_tftp_dir,
                force_path=args.force_path,
            )
            _emit(res.to_dict(), as_json=args.as_json)
            return 0

        if args.subcommand == "pull":
            res = deployer.pull(
                args.remote_path,
                args.local_dest,
                verify=False if args.no_verify else None,
                host_ip=args.host_ip,
                port=args.port,
                external_tftp_dir=args.external_tftp_dir,
            )
            _emit(res.to_dict(), as_json=args.as_json)
            return 0

        if args.subcommand == "update":
            res = deployer.update(
                args.local_file,
                args.remote_path,
                artifact_type=args.artifact_type,
                stop_cmd=args.stop_cmd,
                start_cmd=args.start_cmd,
                startup_wait_sec=args.wait,
                backup=not args.no_backup,
                fix_crlf=args.fix_crlf,
                verify=False if args.no_verify else None,
                host_ip=args.host_ip,
                port=args.port,
                external_tftp_dir=args.external_tftp_dir,
                force_path=args.force_path,
            )
            _emit(res.to_dict(), as_json=args.as_json)
            return 0

        if args.subcommand == "rollback":
            res = deployer.rollback(
                args.remote_path,
                stop_cmd=args.stop_cmd,
                start_cmd=args.start_cmd,
                force_path=args.force_path,
            )
            _emit(res, as_json=args.as_json)
            return 0

        parser.error(f"Unknown subcommand: {args.subcommand}")
        return 2

    except (ConfigError, DeployError, TelnetError, TftpServerError) as exc:
        if args.as_json:
            print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False, indent=2), file=sys.stderr)
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
