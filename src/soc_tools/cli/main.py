"""`soc-tftp` 命令行工具：面向人工终端与任意 AI Agent 通用的 Linux SoC TFTP/Telnet 自动化工具。

提供子命令：
- `scan`     ：高速并发扫描本机局域网网段内所有开放 Telnet 端口的设备（可选 `--probe` 探测架构与内核）
- `devices`  ：列举已配置设备（自动隐藏密码）
- `device`   ：免手改配置管理（`device set` 新增/更新设备 IP 或凭据，`device remove` 删除设备）
- `ping`     ：测试 Telnet 连通与登录（支持传别名或直接传 IP）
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
from soc_tools.core.config import (
    ConfigError,
    is_ipv4_address,
    load_config,
    load_config_or_empty,
    remove_device_entry,
    save_device_entry,
)
from soc_tools.core.deployer import DeployError, SocDeployer
from soc_tools.core.scanner import ScanError, scan_telnet_devices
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


def _emit_scan_human(result: dict[str, Any]) -> None:
    """面向人工终端的局域网扫描结果友好展示。"""
    subnets = ", ".join(result["scanned_subnets"])
    print(
        f"扫描网段: {subnets} | 扫描主机: {result['scanned_hosts']} | "
        f"端口: {result['port']} | 发现可 Telnet 设备: {result['found_count']} 台 | 耗时: {result['duration_sec']}s"
    )
    if not result["devices"]:
        print("未发现开放 Telnet 端口的设备。")
        return
    for d in result["devices"]:
        mac_tag = f" [MAC: {d['mac']}]" if d.get("mac") else ""
        if d.get("matched_device"):
            by = f"/{d['matched_by'].upper()}" if d.get("matched_by") else ""
            change = f" (IP变更: {d['previous_ip']} -> {d['ip']})" if d.get("ip_changed") else ""
            alias = f" [已登记{by}: {d['matched_device']}{change}]"
        else:
            alias = ""
        hint = f" ({d['guessed_hint']})" if d.get("guessed_hint") else ""
        print(f"  - {d['ip']}:{d['port']} ({d['latency_ms']}ms){mac_tag}{alias}{hint}")
        if d.get("banner"):
            print(f"      Banner: {d['banner']}")
        if d.get("login_probed"):
            if d.get("login_ok"):
                print(
                    f"      登录探测: 成功 (user={d['matched_username']}, arch={d['detected_arch']}, "
                    f"推荐模板={d['suggested_profile']})"
                )
                print(f"      内核信息: {d['uname']}")
            else:
                print("      登录探测: 未命中已配置凭据（可传 -u/-p 指定账号密码）")
    if result.get("synced_devices"):
        print("已自动同步回写 devices.yaml:")
        for s in result["synced_devices"]:
            print(f"  * {s['device']}: ip={s['ip']} mac={s['mac']}")


def _add_device_override_args(parser: argparse.ArgumentParser) -> None:
    """为所有面向单设备的命令添加免手改配置运行时覆盖参数。"""
    parser.add_argument("--ip", dest="override_ip", help="临时覆盖设备 IP（DHCP 变 IP 时无需手改 devices.yaml）")
    parser.add_argument("--profile", help="直传 IP 时指定芯片模板（如 allwinner-t113 / nationalchip-gx3201h）")
    parser.add_argument("-u", "--user", dest="username", help="临时覆盖 Telnet 登录用户名")
    parser.add_argument("-p", "--password", dest="password", help="临时覆盖 Telnet 登录密码")
    parser.add_argument("--telnet-port", type=int, help="临时覆盖 Telnet 端口（默认 23）")
    parser.add_argument(
        "--save-as",
        help="可选：将本次使用的 IP/模板/凭据自动写入或更新到 devices.yaml 中的指定别名",
    )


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
        description="Linux SoC 自动 TFTP 传输、安全原子更新、回滚、局域网扫描与 Telnet 运维命令行工具。",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("-c", "--config", help="指定 devices.yaml 配置文件路径（也可设置环境变量 SOC_TOOLS_CONFIG）")
    parser.add_argument("--json", action="store_true", dest="as_json", help="输出结构化 JSON（推荐 AI Agent 使用）")

    sub = parser.add_subparsers(dest="subcommand", required=True)

    # scan：扫描本机局域网下开放 Telnet 的所有设备 IP
    p_scan = sub.add_parser("scan", help="扫描本机局域网网段内所有开放 Telnet 端口的设备 IP")
    p_scan.add_argument("--subnet", help="指定私网网段（如 192.168.1.0/24 或 192.168.1.111，默认自动探测本机主网卡网段）")
    p_scan.add_argument("--all-interfaces", action="store_true", help="扫描本机所有私有局域网网卡对应的子网")
    p_scan.add_argument("--port", type=int, default=23, help="扫描的目标 TCP 端口（默认 23）")
    p_scan.add_argument("--timeout", type=float, default=0.35, help="单主机 TCP 连接超时秒数（默认 0.35s）")
    p_scan.add_argument("--workers", type=int, default=64, help="并发扫描线程数（默认 64）")
    p_scan.add_argument(
        "--probe",
        action="store_true",
        help="对发现的 Telnet 设备尝试用已配置凭据（或 -u/-p）登录并探测 uname 与芯片架构",
    )
    p_scan.add_argument(
        "--sync-ips",
        action="store_true",
        help="将扫描到的 MAC 地址及按 MAC 识别出的 DHCP 新 IP 自动同步回写到 devices.yaml",
    )
    p_scan.add_argument("-u", "--user", dest="username", help="配合 --probe 使用的优先测试用户名")
    p_scan.add_argument("-p", "--password", dest="password", help="配合 --probe 使用的优先测试密码")

    # devices：列出设备清单
    sub.add_parser("devices", help="列出所有已配置的 SoC 设备及芯片模板")

    # device：免手改配置管理（set / remove）
    p_dev = sub.add_parser("device", help="以命令行方式新增、更新或删除 devices.yaml 中的设备（免手改 YAML）")
    dev_sub = p_dev.add_subparsers(dest="device_action", required=True)

    p_dev_set = dev_sub.add_parser("set", help="新增或更新一台设备配置")
    p_dev_set.add_argument("alias", help="设备别名（如 gx3201h-dev、t113-bench）")
    p_dev_set.add_argument("--ip", help="设备 IPv4 地址")
    p_dev_set.add_argument("--mac", help="设备网卡 MAC 地址（如 aa:bb:cc:dd:ee:ff，用于多台同款板子 DHCP 换 IP 自动识别）")
    p_dev_set.add_argument("--profile", help="关联的芯片模板名（如 allwinner-t113 / nationalchip-gx3201h）")
    p_dev_set.add_argument("--arch", help="设备 CPU 架构说明")
    p_dev_set.add_argument("--desc", dest="description", help="设备备注描述")
    p_dev_set.add_argument("-u", "--user", dest="username", help="Telnet 用户名")
    p_dev_set.add_argument("-p", "--password", dest="password", help="Telnet 密码")
    p_dev_set.add_argument("--telnet-port", type=int, help="Telnet 端口")
    p_dev_set.add_argument("--default", action="store_true", dest="set_default", help="设为 default_device")

    p_dev_rm = dev_sub.add_parser("remove", help="从 devices.yaml 中删除一台设备")
    p_dev_rm.add_argument("alias", help="要删除的设备别名")

    # ping：连通性探测
    p_ping = sub.add_parser("ping", help="测试指定设备（别名或直接 IP）的 Telnet 连通与登录")
    p_ping.add_argument("device", nargs="?", help="设备别名或直接 IPv4 地址（如 192.168.1.105）")
    _add_device_override_args(p_ping)

    # doctor：环境自检
    p_doc = sub.add_parser("doctor", help="体检本机网卡 IP、UDP 端口绑定、Telnet 登录及板端工具链状态")
    p_doc.add_argument("device", nargs="?", help="设备别名或直接 IPv4 地址")
    _add_device_override_args(p_doc)

    # exec：远端命令执行
    p_exec = sub.add_parser("exec", help="通过 Telnet 在板端执行单条 Shell 命令")
    p_exec.add_argument("device", help="设备别名或直接 IPv4 地址")
    p_exec.add_argument("command", help="要在板端执行的 Shell 命令字符串")
    p_exec.add_argument("--timeout", type=float, help="命令执行超时秒数")
    p_exec.add_argument(
        "--allow-dangerous",
        action="store_true",
        help="显式放行高危命令拦截（如 reboot、原始 Flash 写入等，谨慎使用）",
    )
    _add_device_override_args(p_exec)

    # push：下发文件到板端
    p_push = sub.add_parser("push", help="通过 TFTP 将本地或 ssh:// 远程文件推送到板端")
    p_push.add_argument("device", help="设备别名或直接 IPv4 地址")
    p_push.add_argument("local_file", help="本地文件路径，或 ssh://user@host/abs/path")
    p_push.add_argument("remote_path", help="板端目标绝对路径（以 '/' 结尾时自动沿用源文件名）")
    p_push.add_argument("--force-path", action="store_true", help="允许写入 allowed_write_prefixes 白名单之外的路径")
    _add_device_override_args(p_push)
    _add_tftp_override_args(p_push)

    # pull：从板端拉回文件
    p_pull = sub.add_parser("pull", help="通过 TFTP 将板端文件拉回到本地")
    p_pull.add_argument("device", help="设备别名或直接 IPv4 地址")
    p_pull.add_argument("remote_path", help="板端源绝对路径")
    p_pull.add_argument(
        "local_dest",
        nargs="?",
        default=".",
        help="本地保存路径或目录（默认保存到当前目录 '.'）",
    )
    _add_device_override_args(p_pull)
    _add_tftp_override_args(p_pull)

    # update：安全原子更新
    p_upd = sub.add_parser(
        "update",
        help="安全原子更新可执行文件、.so 动态库或配置文件（含暂存、MD5 校验、.bak 备份与原子 rename）",
    )
    p_upd.add_argument("device", help="设备别名或直接 IPv4 地址")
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
    _add_device_override_args(p_upd)
    _add_tftp_override_args(p_upd)

    # rollback：一键回滚
    p_rb = sub.add_parser("rollback", help="从 <remote_path>.bak 备份文件原子回滚恢复旧版")
    p_rb.add_argument("device", help="设备别名或直接 IPv4 地址")
    p_rb.add_argument("remote_path", help="板端目标绝对路径")
    p_rb.add_argument("--stop-cmd", help="回滚前执行的停服命令")
    p_rb.add_argument("--start-cmd", help="回滚后执行的启动命令")
    p_rb.add_argument("--force-path", action="store_true", help="允许回滚白名单之外的路径")
    _add_device_override_args(p_rb)

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI 主入口函数，返回标准 POSIX 进程退出码。"""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        # 1. 局域网扫描支持零配置文件直接运行
        if args.subcommand == "scan":
            cfg = load_config_or_empty(args.config)
            res = scan_telnet_devices(
                config=cfg if cfg.devices or cfg.profiles or cfg.credentials_pool else None,
                subnet=args.subnet,
                all_interfaces=args.all_interfaces,
                port=args.port,
                timeout=args.timeout,
                max_workers=args.workers,
                probe_login=args.probe,
                username=args.username,
                password=args.password,
                sync_ips=args.sync_ips,
            )
            if args.as_json:
                _emit(res, as_json=True)
            else:
                _emit_scan_human(res)
            return 0

        # 2. 免手改设备配置子命令（device set / remove）
        if args.subcommand == "device":
            if args.device_action == "set":
                path, summary = save_device_entry(
                    args.alias,
                    config_path=args.config,
                    ip=args.ip,
                    mac=args.mac,
                    profile=args.profile,
                    arch=args.arch,
                    description=args.description,
                    username=args.username,
                    password=args.password,
                    telnet_port=args.telnet_port,
                    set_default=args.set_default,
                )
                _emit({"ok": True, "config_path": str(path), "device": summary}, as_json=args.as_json)
                return 0
            if args.device_action == "remove":
                path = remove_device_entry(args.alias, config_path=args.config)
                _emit({"ok": True, "config_path": str(path), "removed": args.alias}, as_json=args.as_json)
                return 0

        # 3. devices 列表展示
        if args.subcommand == "devices":
            cfg = load_config(args.config)
            payload = {
                "config_path": str(cfg.config_path),
                "default_device": cfg.default_device,
                "profiles": list(cfg.profiles.keys()),
                "devices": [d.public_summary() for d in cfg.list_devices()],
            }
            _emit(payload, as_json=args.as_json)
            return 0

        # 4. 单设备操作：当用户直接传入 IPv4 地址（或 --ip）时，允许在无 devices.yaml 情况下零配置运行
        dev_arg = getattr(args, "device", None)
        override_ip = getattr(args, "override_ip", None)
        if is_ipv4_address(dev_arg) or (not dev_arg and is_ipv4_address(override_ip)):
            cfg = load_config_or_empty(args.config)
        else:
            cfg = load_config(args.config)

        device = cfg.resolve_device(
            dev_arg,
            ip=override_ip,
            profile=getattr(args, "profile", None),
            username=getattr(args, "username", None),
            password=getattr(args, "password", None),
            telnet_port=getattr(args, "telnet_port", None),
        )

        # 若指定了 --save-as，自动把本次设备参数写入/更新到 devices.yaml
        save_as = getattr(args, "save_as", None)
        if save_as:
            save_device_entry(
                save_as,
                config_path=args.config or cfg.config_path,
                ip=device.ip,
                profile=device.profile,
                username=device.telnet.username,
                password=device.telnet.password,
                telnet_port=device.telnet.port,
            )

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
                        "ip": device.ip,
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

    except (ConfigError, DeployError, ScanError, TelnetError, TftpServerError) as exc:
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
