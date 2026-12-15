"""SoC 高层部署引擎：统筹 Telnet 与 TFTP 传输、安全原子更新、回滚与设备诊断。

核心能力：
- 支持本地文件及 `ssh://user@host/path` 远程 Linux 编译服务器产物直传；
- 兼容内置临时 TFTP 服务与外部 TFTP 目录两种模式；
- 针对可执行程序、`.so` 动态库与配置文件分别采取安全策略：
  1. 暂存至 `/tmp` 并校验 `md5sum`；
  2. 备份旧文件至 `.bak`；
  3. 拷贝至目标文件同一挂载点后原子 `mv -f` 替换（避免 `Text file busy` 与 `.so` `SIGBUS`）；
  4. 配置文件自动检测并转换 Windows CRLF 为 LF；
  5. 执行 `sync` 落盘，支持可选停启命令与一键回滚。
"""

from __future__ import annotations

import hashlib
import posixpath
import re
import secrets
import shlex
import shutil
import subprocess
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

from soc_tools.core.config import ResolvedDevice, TftpConfig
from soc_tools.core.telnet_client import CommandResult, TelnetClient
from soc_tools.core.tftp_server import (
    EphemeralTftpServer,
    detect_local_ip_for_target,
)


class DeployError(RuntimeError):
    """文件拉取、TFTP 传输、校验、更新或回滚失败时抛出。"""


@dataclass
class TransferResult:
    """单次 push/pull 文件传输的结构化返回结果。"""

    device: str
    direction: Literal["push", "pull"]
    local_path: str
    remote_path: str
    host_ip: str
    tftp_port: int
    tftp_mode: str
    bytes_transferred: int
    local_md5: str
    remote_md5: str | None
    verified: bool
    duration_sec: float
    retransmits: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class UpdateResult:
    """单次安全原子更新（update）的结构化返回结果。"""

    device: str
    local_path: str
    remote_path: str
    artifact_type: str
    bytes_transferred: int
    md5: str
    verified: bool
    backup_path: str | None
    crlf_converted: bool
    stop_output: str | None = None
    start_output: str | None = None
    duration_sec: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def compute_md5(path: Path) -> str:
    """分块计算本地文件 MD5 摘要。"""
    h = hashlib.md5()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _normalize_remote_path(remote_path: str) -> str:
    """规范化并校验板端 POSIX 绝对路径，拦截相对路径与目录穿越。"""
    if not remote_path or not remote_path.startswith("/"):
        raise DeployError(f"Remote path must be an absolute POSIX path starting with '/': {remote_path!r}")
    norm = posixpath.normpath(remote_path)
    if ".." in norm.split("/"):
        raise DeployError(f"Invalid remote path traversal: {remote_path!r}")
    return norm


def validate_remote_write_path(device: ResolvedDevice, remote_path: str, *, force: bool = False) -> str:
    """按设备配置的目录白名单与受保护路径清单校验写入目标是否安全。"""
    norm = _normalize_remote_path(remote_path)
    if force:
        return norm

    if norm in device.deploy.forbidden_exact_paths:
        raise DeployError(
            f"Refusing to overwrite protected system path '{norm}'. "
            "Specify a full file path inside an allowed directory or pass --force-path."
        )

    allowed = False
    for prefix in device.deploy.allowed_write_prefixes:
        p = posixpath.normpath(prefix)
        if norm == p or norm.startswith(p.rstrip("/") + "/"):
            allowed = True
            break
    if not allowed:
        raise DeployError(
            f"Remote path '{norm}' is outside allowed_write_prefixes {device.deploy.allowed_write_prefixes}. "
            "Update devices.yaml or pass --force-path to override."
        )
    return norm


def detect_artifact_type(local_path: Path, remote_path: str) -> Literal["bin", "so", "conf"]:
    """结合文件名后缀与 ELF 魔数自动识别部署产物类型（bin / so / conf）。"""
    name = posixpath.basename(remote_path).lower() or local_path.name.lower()
    if re.search(r"\.so(\.\d+)*$", name):
        return "so"
    if any(
        name.endswith(ext)
        for ext in (".conf", ".cfg", ".ini", ".json", ".yaml", ".yml", ".xml", ".txt", ".env", ".service")
    ):
        return "conf"
    try:
        magic = local_path.read_bytes()[:4]
        if magic == b"\x7fELF":
            return "so" if ".so" in name else "bin"
    except OSError:
        pass
    if name.endswith(".sh"):
        return "bin"
    return "conf"


def fetch_source_file(source: str, temp_dir: Path) -> tuple[Path, bool]:
    """解析本地文件路径，或通过本机 `scp` 从 `ssh://[user@]host[:port]/path` 拉取远程编译产物。

    返回 `(解析后的本地路径, 是否为临时文件)`。
    """
    if source.startswith("ssh://"):
        parsed = urlparse(source)
        if not parsed.hostname or not parsed.path:
            raise DeployError(f"Invalid ssh:// source URL: {source!r}")
        user_part = f"{parsed.username}@" if parsed.username else ""
        remote_spec = f"{user_part}{parsed.hostname}:{parsed.path}"
        filename = posixpath.basename(parsed.path.rstrip("/")) or "remote_file"
        dst = temp_dir / filename
        cmd = ["scp", "-q"]
        if parsed.port:
            cmd.extend(["-P", str(parsed.port)])
        cmd.extend([remote_spec, str(dst)])
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if proc.returncode != 0:
            raise DeployError(f"Failed to fetch remote source via scp ({source}): {proc.stderr.strip()}")
        if not dst.is_file():
            raise DeployError(f"scp succeeded but file not found at {dst}")
        return dst, True

    path = Path(source).expanduser()
    if not path.is_file():
        raise DeployError(f"Local source file not found: {path}")
    return path.resolve(), False


def build_tftp_command(
    tftp_cfg: TftpConfig,
    *,
    direction: Literal["get", "put"],
    host_ip: str,
    port: int,
    remote_name: str,
    board_local_path: str,
) -> str:
    """构造板端执行的 BusyBox `tftp` 命令（也支持通过模板适配非 BusyBox 变种）。"""
    template = tftp_cfg.command_template_get if direction == "get" else tftp_cfg.command_template_put
    if template:
        return template.format(
            host=host_ip,
            port=port,
            remote=remote_name,
            local=board_local_path,
            block_size=tftp_cfg.block_size,
        )

    flag = "-g" if direction == "get" else "-p"
    parts = ["tftp", flag]
    if tftp_cfg.supports_block_size and tftp_cfg.block_size and tftp_cfg.block_size != 512:
        parts.extend(["-b", str(tftp_cfg.block_size)])
    parts.extend(["-r", shlex.quote(remote_name), "-l", shlex.quote(board_local_path), host_ip])
    # 仅在支持自定义端口且端口非 69 时附加 PORT 参数，保持对老版本的最佳兼容
    if tftp_cfg.supports_custom_port and port != 69:
        parts.append(str(port))
    return " ".join(parts)


class SocDeployer:
    """绑定单台已解析设备的 Telnet + TFTP 部署与运维控制器。"""

    def __init__(self, device: ResolvedDevice) -> None:
        self.device = device

    def _effective_tftp_config(
        self,
        *,
        host_ip: str | None = None,
        port: int | None = None,
        external_tftp_dir: str | None = None,
    ) -> tuple[TftpConfig, str]:
        """合并命令行临时覆盖项并解析最终本机网卡 IP。"""
        cfg = self.device.tftp.model_copy(deep=True)
        if external_tftp_dir:
            cfg.mode = "external"
            cfg.external_root = external_tftp_dir
        if host_ip:
            cfg.host_ip = host_ip
        if port is not None:
            cfg.port = port

        if not cfg.supports_custom_port:
            cfg.port = 69

        resolved_ip = cfg.host_ip or detect_local_ip_for_target(self.device.ip)
        return cfg, resolved_ip

    def _verify_remote_file(
        self, client: TelnetClient, remote_path: str, expected_md5: str, expected_size: int
    ) -> tuple[bool, str | None]:
        """在板端校验文件完整性：优先使用 md5sum，板端未裁剪该命令则回退为 wc -c 字节数比对。"""
        qpath = shlex.quote(remote_path)
        cmd = (
            f"if command -v md5sum >/dev/null 2>&1; then "
            f"echo MD5:$(md5sum {qpath} | awk '{{print $1}}'); "
            f"else echo SIZE:$(wc -c < {qpath} | tr -d ' '); fi"
        )
        res = client.exec_command(cmd, timeout=30.0)
        if res.exit_code != 0:
            raise DeployError(f"Failed to verify remote file {remote_path}: {res.stdout}")

        line = res.stdout.strip().splitlines()[-1].strip() if res.stdout.strip() else ""
        if line.startswith("MD5:"):
            remote_md5 = line[4:].strip().lower()
            return (remote_md5 == expected_md5.lower()), remote_md5
        if line.startswith("SIZE:"):
            remote_size = int(line[5:].strip())
            return (remote_size == expected_size), None
        raise DeployError(f"Unexpected remote checksum output: {res.stdout!r}")

    def ping(self) -> dict[str, Any]:
        """验证 Telnet 网络连通与账号登录，并返回内核 uname 信息。"""
        with TelnetClient(self.device.ip, self.device.telnet) as client:
            res = client.exec_command("uname -a", timeout=10.0)
            return {
                "device": self.device.name,
                "ip": self.device.ip,
                "reachable": True,
                "uname": res.stdout.strip(),
                "duration_sec": res.duration_sec,
            }

    def exec(
        self, command: str, *, timeout: float | None = None, allow_dangerous: bool = False
    ) -> CommandResult:
        """通过 Telnet 在板端执行单条命令并返回 stdout 与真实退出码。"""
        with TelnetClient(self.device.ip, self.device.telnet) as client:
            return client.exec_command(command, timeout=timeout, allow_dangerous=allow_dangerous)

    def doctor(self) -> dict[str, Any]:
        """全面体检：本机出口网卡探测、UDP 绑定、Telnet 登录、板端常用工具与 /tmp 空间。"""
        report: dict[str, Any] = {
            "device": self.device.public_summary(),
            "checks": {},
        }
        # 1. 检测通往目标板子的本机局域网 IP
        try:
            local_ip = self.device.tftp.host_ip or detect_local_ip_for_target(self.device.ip)
            report["checks"]["local_ip"] = {"ok": True, "ip": local_ip}
        except Exception as exc:
            local_ip = None
            report["checks"]["local_ip"] = {"ok": False, "error": str(exc)}

        # 2. 试绑定临时 UDP 端口（检测权限与端口冲突）
        if local_ip and self.device.tftp.mode == "ephemeral":
            import socket

            req_port = 69 if not self.device.tftp.supports_custom_port else self.device.tftp.port
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                s.bind((local_ip, req_port))
                actual_port = s.getsockname()[1]
                report["checks"]["udp_bind"] = {"ok": True, "bind": f"{local_ip}:{actual_port}"}
            except OSError as exc:
                report["checks"]["udp_bind"] = {"ok": False, "error": str(exc)}
            finally:
                s.close()

        # 3. Telnet 登录并探测板端 BusyBox/Buildroot 工具集及磁盘剩余空间
        try:
            with TelnetClient(self.device.ip, self.device.telnet) as client:
                uname = client.exec_command("uname -a", timeout=10.0).stdout.strip()
                tools_cmd = (
                    "for t in tftp md5sum sha256sum gdbserver killall fuser lsof svc readlink dos2unix; "
                    "do if command -v $t >/dev/null 2>&1; then echo $t=yes; else echo $t=no; fi; done"
                )
                tools_out = client.exec_command(tools_cmd, timeout=15.0).stdout
                tools_map: dict[str, bool] = {}
                for line in tools_out.splitlines():
                    if "=" in line:
                        k, v = line.split("=", 1)
                        tools_map[k.strip()] = v.strip() == "yes"

                tftp_help = client.exec_command("tftp --help 2>&1 | head -n 12", timeout=10.0).stdout.strip()
                df_tmp = client.exec_command(
                    f"df -h {shlex.quote(self.device.deploy.staging_dir)} 2>&1", timeout=10.0
                ).stdout.strip()

                report["checks"]["telnet"] = {"ok": True, "uname": uname}
                report["checks"]["board_tools"] = tools_map
                report["checks"]["tftp_help"] = tftp_help
                report["checks"]["staging_disk"] = df_tmp
        except Exception as exc:
            report["checks"]["telnet"] = {"ok": False, "error": str(exc)}

        return report

    def push(
        self,
        source: str,
        remote_path: str,
        *,
        verify: bool | None = None,
        host_ip: str | None = None,
        port: int | None = None,
        external_tftp_dir: str | None = None,
        force_path: bool = False,
        client: TelnetClient | None = None,
    ) -> TransferResult:
        """将本地文件（或 `ssh://` 远程编译产物）通过 TFTP 推送到板端 `remote_path`。"""
        do_verify = self.device.deploy.verify_checksum if verify is None else verify
        tftp_cfg, local_ip = self._effective_tftp_config(
            host_ip=host_ip, port=port, external_tftp_dir=external_tftp_dir
        )

        with tempfile.TemporaryDirectory(prefix="soc_push_") as tmp_dir_str:
            local_file, _ = fetch_source_file(source, Path(tmp_dir_str))
            # 目标路径以 '/' 结尾时，自动补全源文件名（如 `/tmp/` -> `/tmp/app`）
            effective_remote = (
                posixpath.join(remote_path, local_file.name)
                if remote_path.endswith("/")
                else remote_path
            )
            norm_remote = validate_remote_write_path(self.device, effective_remote, force=force_path)
            local_md5 = compute_md5(local_file)
            local_size = local_file.stat().st_size
            stage_name = f"soc_{secrets.token_hex(4)}_{local_file.name}"

            owns_client = client is None
            active_client = client if client is not None else TelnetClient(self.device.ip, self.device.telnet)
            try:
                if owns_client:
                    active_client.connect()

                parent_dir = posixpath.dirname(norm_remote)
                if parent_dir and parent_dir != "/":
                    mk = active_client.exec_command(f"mkdir -p {shlex.quote(parent_dir)}", timeout=15.0)
                    if mk.exit_code != 0:
                        raise DeployError(f"Failed to create parent directory {parent_dir}: {mk.stdout}")

                stats = self._run_tftp_push(
                    active_client,
                    tftp_cfg=tftp_cfg,
                    local_ip=local_ip,
                    local_file=local_file,
                    stage_name=stage_name,
                    board_target_path=norm_remote,
                )

                remote_md5: str | None = None
                verified = False
                if do_verify:
                    verified, remote_md5 = self._verify_remote_file(
                        active_client, norm_remote, local_md5, local_size
                    )
                    if not verified:
                        raise DeployError(
                            f"Checksum mismatch after push to {norm_remote}: "
                            f"local md5={local_md5} ({local_size}B), remote md5={remote_md5}"
                        )

                return TransferResult(
                    device=self.device.name,
                    direction="push",
                    local_path=str(local_file),
                    remote_path=norm_remote,
                    host_ip=local_ip,
                    tftp_port=stats.port,
                    tftp_mode=tftp_cfg.mode,
                    bytes_transferred=local_size,
                    local_md5=local_md5,
                    remote_md5=remote_md5,
                    verified=verified,
                    duration_sec=stats.duration_sec,
                    retransmits=stats.retransmits,
                )
            finally:
                if owns_client:
                    active_client.close()

    def _run_tftp_push(
        self,
        client: TelnetClient,
        *,
        tftp_cfg: TftpConfig,
        local_ip: str,
        local_file: Path,
        stage_name: str,
        board_target_path: str,
    ) -> _TftpRunInfo:
        """执行底层 TFTP 下发（根据模式走外部 TFTP 目录或内置临时 TFTP 服务）。"""
        if tftp_cfg.mode == "external":
            if not tftp_cfg.external_root:
                raise DeployError("tftp.mode is 'external' but tftp.external_root is not configured.")
            ext_root = Path(tftp_cfg.external_root).expanduser()
            if not ext_root.is_dir():
                raise DeployError(f"External TFTP root directory does not exist: {ext_root}")
            staged = ext_root / stage_name
            shutil.copy2(local_file, staged)
            try:
                use_port = tftp_cfg.port or 69
                cmd = build_tftp_command(
                    tftp_cfg,
                    direction="get",
                    host_ip=local_ip,
                    port=use_port,
                    remote_name=stage_name,
                    board_local_path=board_target_path,
                )
                res = client.exec_command(cmd, timeout=tftp_cfg.timeout)
                if res.exit_code != 0:
                    raise DeployError(
                        f"Board tftp download failed (rc={res.exit_code}): {res.stdout}\nCommand: {cmd}"
                    )
                return _TftpRunInfo(port=use_port, duration_sec=res.duration_sec, retransmits=0)
            finally:
                try:
                    staged.unlink(missing_ok=True)
                except OSError:
                    pass

        # 内置临时 TFTP 服务模式
        with EphemeralTftpServer(
            local_ip,
            tftp_cfg.port,
            mode="serve",
            remote_name=stage_name,
            local_path=local_file,
            retransmit_timeout=tftp_cfg.retransmit_timeout,
            max_retries=tftp_cfg.max_retries,
        ) as srv:
            cmd = build_tftp_command(
                tftp_cfg,
                direction="get",
                host_ip=local_ip,
                port=srv.port,
                remote_name=stage_name,
                board_local_path=board_target_path,
            )
            res = client.exec_command(cmd, timeout=tftp_cfg.timeout)
            srv.stats.wait(timeout=3.0)
            if res.exit_code != 0:
                extra = f" | Server error: {srv.stats.error}" if srv.stats.error else ""
                firewall_hint = ""
                if srv.stats.bytes_transferred == 0 and not srv.stats.peer_ip:
                    firewall_hint = (
                        f" | Hint: TFTP server at {local_ip}:{srv.port} received NO packets from "
                        f"{self.device.ip}. Check Windows Firewall for Python UDP or verify LAN routing."
                    )
                raise DeployError(
                    f"Board tftp download failed (rc={res.exit_code}): {res.stdout}{extra}{firewall_hint}\n"
                    f"Command: {cmd}"
                )
            if srv.stats.error:
                raise DeployError(f"TFTP server error during push: {srv.stats.error}")
            return _TftpRunInfo(
                port=srv.port,
                duration_sec=srv.stats.duration_sec or res.duration_sec,
                retransmits=srv.stats.retransmits,
            )

    def pull(
        self,
        remote_path: str,
        local_dest: str,
        *,
        verify: bool | None = None,
        host_ip: str | None = None,
        port: int | None = None,
        external_tftp_dir: str | None = None,
        client: TelnetClient | None = None,
    ) -> TransferResult:
        """从板端通过 TFTP 拉取文件到本地指定路径或目录。"""
        norm_remote = _normalize_remote_path(remote_path)
        dst_path = Path(local_dest).expanduser()
        if dst_path.is_dir():
            dst_path = dst_path / posixpath.basename(norm_remote)
        dst_path = dst_path.resolve()
        dst_path.parent.mkdir(parents=True, exist_ok=True)

        do_verify = self.device.deploy.verify_checksum if verify is None else verify
        tftp_cfg, local_ip = self._effective_tftp_config(
            host_ip=host_ip, port=port, external_tftp_dir=external_tftp_dir
        )
        stage_name = f"soc_pull_{secrets.token_hex(4)}_{posixpath.basename(norm_remote)}"

        owns_client = client is None
        active_client = client if client is not None else TelnetClient(self.device.ip, self.device.telnet)
        try:
            if owns_client:
                active_client.connect()

            # 传输前先确认板端源文件存在
            chk = active_client.exec_command(f"test -f {shlex.quote(norm_remote)}", timeout=10.0)
            if chk.exit_code != 0:
                raise DeployError(f"Remote file does not exist on {self.device.name}: {norm_remote}")

            if tftp_cfg.mode == "external":
                if not tftp_cfg.external_root:
                    raise DeployError("tftp.mode is 'external' but tftp.external_root is not configured.")
                ext_root = Path(tftp_cfg.external_root).expanduser()
                staged = ext_root / stage_name
                use_port = tftp_cfg.port or 69
                cmd = build_tftp_command(
                    tftp_cfg,
                    direction="put",
                    host_ip=local_ip,
                    port=use_port,
                    remote_name=stage_name,
                    board_local_path=norm_remote,
                )
                res = active_client.exec_command(cmd, timeout=tftp_cfg.timeout)
                if res.exit_code != 0:
                    raise DeployError(f"Board tftp upload failed (rc={res.exit_code}): {res.stdout}")
                if not staged.is_file():
                    raise DeployError(f"Upload finished but file missing in external TFTP root: {staged}")
                shutil.move(str(staged), str(dst_path))
                run_info = _TftpRunInfo(port=use_port, duration_sec=res.duration_sec, retransmits=0)
            else:
                with EphemeralTftpServer(
                    local_ip,
                    tftp_cfg.port,
                    mode="receive",
                    remote_name=stage_name,
                    local_path=dst_path,
                    retransmit_timeout=tftp_cfg.retransmit_timeout,
                    max_retries=tftp_cfg.max_retries,
                ) as srv:
                    cmd = build_tftp_command(
                        tftp_cfg,
                        direction="put",
                        host_ip=local_ip,
                        port=srv.port,
                        remote_name=stage_name,
                        board_local_path=norm_remote,
                    )
                    res = active_client.exec_command(cmd, timeout=tftp_cfg.timeout)
                    srv.stats.wait(timeout=3.0)
                    if res.exit_code != 0:
                        extra = f" | Server error: {srv.stats.error}" if srv.stats.error else ""
                        raise DeployError(
                            f"Board tftp upload failed (rc={res.exit_code}): {res.stdout}{extra}\nCommand: {cmd}"
                        )
                    if srv.stats.error or not srv.stats.completed:
                        raise DeployError(
                            f"TFTP server did not complete receiving {norm_remote}: {srv.stats.error}"
                        )
                    run_info = _TftpRunInfo(
                        port=srv.port,
                        duration_sec=srv.stats.duration_sec or res.duration_sec,
                        retransmits=srv.stats.retransmits,
                    )

            local_md5 = compute_md5(dst_path)
            local_size = dst_path.stat().st_size
            remote_md5: str | None = None
            verified = False
            if do_verify:
                verified, remote_md5 = self._verify_remote_file(
                    active_client, norm_remote, local_md5, local_size
                )
                if not verified:
                    raise DeployError(
                        f"Checksum mismatch after pull from {norm_remote}: "
                        f"local md5={local_md5} ({local_size}B), remote md5={remote_md5}"
                    )

            return TransferResult(
                device=self.device.name,
                direction="pull",
                local_path=str(dst_path),
                remote_path=norm_remote,
                host_ip=local_ip,
                tftp_port=run_info.port,
                tftp_mode=tftp_cfg.mode,
                bytes_transferred=local_size,
                local_md5=local_md5,
                remote_md5=remote_md5,
                verified=verified,
                duration_sec=run_info.duration_sec,
                retransmits=run_info.retransmits,
            )
        finally:
            if owns_client:
                active_client.close()

    def update(
        self,
        source: str,
        remote_path: str,
        *,
        artifact_type: Literal["auto", "bin", "so", "conf"] = "auto",
        stop_cmd: str | None = None,
        start_cmd: str | None = None,
        startup_wait_sec: float = 1.5,
        backup: bool = True,
        fix_crlf: bool | None = None,
        verify: bool | None = None,
        host_ip: str | None = None,
        port: int | None = None,
        external_tftp_dir: str | None = None,
        force_path: bool = False,
    ) -> UpdateResult:
        """安全原子更新流程（适用于可执行程序、.so 动态库和配置文件）。

        执行步骤：
        1. 拉取本地或 `ssh://` 源文件；若是文本配置则可选将 CRLF 转为 LF；
        2. 通过 TFTP 推至 `/tmp` 暂存目录并做 MD5 校验；
        3. 若传入 `stop_cmd`，先停止业务进程；
        4. 将旧文件备份到 `<target>.bak`；
        5. 先复制到目标文件同挂载点的 `<target>.soc_new_*`，赋权后用 `mv -f` 执行同分区原子 rename
           （彻底避免覆盖运行中程序触发 `Text file busy`，以及覆盖映射中的 `.so` 触发 `SIGBUS`）；
        6. 执行 `sync` 落盘，按需执行 `start_cmd` 并等待启动稳定。
        """
        do_verify = self.device.deploy.verify_checksum if verify is None else verify

        with tempfile.TemporaryDirectory(prefix="soc_update_") as tmp_dir_str:
            tmp_dir = Path(tmp_dir_str)
            local_file, _ = fetch_source_file(source, tmp_dir)
            effective_remote = (
                posixpath.join(remote_path, local_file.name)
                if remote_path.endswith("/")
                else remote_path
            )
            norm_remote = validate_remote_write_path(self.device, effective_remote, force=force_path)
            resolved_type = (
                detect_artifact_type(local_file, norm_remote)
                if artifact_type == "auto"
                else artifact_type
            )

            # 文本配置文件自动将 Windows 换行符转为 Linux LF（绝不修改含 NUL 字节的二进制文件）
            should_fix_crlf = (resolved_type == "conf") if fix_crlf is None else fix_crlf
            crlf_converted = False
            send_file = local_file
            if should_fix_crlf and resolved_type == "conf":
                raw = local_file.read_bytes()
                if b"\x00" not in raw and b"\r\n" in raw:
                    send_file = tmp_dir / local_file.name
                    send_file.write_bytes(raw.replace(b"\r\n", b"\n"))
                    crlf_converted = True

            token = secrets.token_hex(4)
            staging_remote = posixpath.join(
                self.device.deploy.staging_dir,
                f".soc_stage_{token}_{posixpath.basename(norm_remote)}",
            )

            with TelnetClient(self.device.ip, self.device.telnet) as client:
                # 步骤 1：推送到板端 /tmp 暂存路径并校验完整性
                xfer = self.push(
                    str(send_file),
                    staging_remote,
                    verify=do_verify,
                    host_ip=host_ip,
                    port=port,
                    external_tftp_dir=external_tftp_dir,
                    force_path=True,
                    client=client,
                )

                stop_out: str | None = None
                start_out: str | None = None
                backup_path: str | None = None

                try:
                    # 步骤 2：可选执行停服命令
                    if stop_cmd:
                        stop_res = client.exec_command(stop_cmd, timeout=30.0)
                        stop_out = stop_res.stdout

                    # 步骤 3：确保父目录存在并备份旧版文件
                    q_target = shlex.quote(norm_remote)
                    q_stage = shlex.quote(staging_remote)
                    parent_dir = posixpath.dirname(norm_remote)
                    if parent_dir and parent_dir != "/":
                        client.exec_command(f"mkdir -p {shlex.quote(parent_dir)}", timeout=15.0)

                    if backup:
                        cand_bak = norm_remote + self.device.deploy.backup_suffix
                        q_bak = shlex.quote(cand_bak)
                        bak_res = client.exec_command(
                            f"if [ -e {q_target} ]; then cp -f {q_target} {q_bak} && echo BACKED_UP; fi",
                            timeout=20.0,
                        )
                        if "BACKED_UP" in bak_res.stdout:
                            backup_path = cand_bak

                    # 步骤 4：同挂载点临时文件 + 原子 mv 替换
                    same_fs_tmp = f"{norm_remote}.soc_new_{token}"
                    q_same_tmp = shlex.quote(same_fs_tmp)
                    chmod_cmd = ""
                    if resolved_type == "bin":
                        chmod_cmd = f"chmod 0755 {q_same_tmp} && "
                    elif resolved_type == "so":
                        chmod_cmd = f"chmod 0644 {q_same_tmp} && "

                    install_cmd = (
                        f"cp -f {q_stage} {q_same_tmp} && "
                        f"{chmod_cmd}"
                        f"mv -f {q_same_tmp} {q_target} && "
                        f"rm -f {q_stage}"
                    )
                    inst_res = client.exec_command(install_cmd, timeout=30.0)
                    if inst_res.exit_code != 0:
                        client.exec_command(f"rm -f {q_same_tmp} {q_stage}", timeout=10.0)
                        raise DeployError(
                            f"Atomic install to {norm_remote} failed (rc={inst_res.exit_code}): {inst_res.stdout}"
                        )

                    # 跨分区拷贝完成后对最终目标路径再校验一次 MD5
                    if do_verify:
                        ok, final_md5 = self._verify_remote_file(
                            client, norm_remote, xfer.local_md5, xfer.bytes_transferred
                        )
                        if not ok:
                            raise DeployError(
                                f"Post-install MD5 mismatch at {norm_remote}: "
                                f"expected {xfer.local_md5}, got {final_md5}"
                            )

                    if self.device.deploy.sync_after_update:
                        client.exec_command("sync", timeout=20.0)

                    # 步骤 5：可选执行启动命令并等待生效
                    if start_cmd:
                        start_res = client.exec_command(start_cmd, timeout=30.0)
                        start_out = start_res.stdout
                        if startup_wait_sec > 0:
                            client.exec_command(f"sleep {startup_wait_sec}", timeout=startup_wait_sec + 10.0)
                except Exception:
                    try:
                        client.exec_command(f"rm -f {shlex.quote(staging_remote)}", timeout=10.0)
                    except Exception:
                        pass
                    raise

                return UpdateResult(
                    device=self.device.name,
                    local_path=str(local_file),
                    remote_path=norm_remote,
                    artifact_type=resolved_type,
                    bytes_transferred=xfer.bytes_transferred,
                    md5=xfer.local_md5,
                    verified=do_verify,
                    backup_path=backup_path,
                    crlf_converted=crlf_converted,
                    stop_output=stop_out,
                    start_output=start_out,
                    duration_sec=xfer.duration_sec,
                )

    def rollback(
        self,
        remote_path: str,
        *,
        stop_cmd: str | None = None,
        start_cmd: str | None = None,
        force_path: bool = False,
    ) -> dict[str, Any]:
        """从 `<remote_path>.bak` 原子回滚恢复旧版本文件并执行 `sync`。"""
        norm_remote = validate_remote_write_path(self.device, remote_path, force=force_path)
        bak_path = norm_remote + self.device.deploy.backup_suffix
        q_target = shlex.quote(norm_remote)
        q_bak = shlex.quote(bak_path)
        q_tmp = shlex.quote(f"{norm_remote}.soc_rb_{secrets.token_hex(3)}")

        with TelnetClient(self.device.ip, self.device.telnet) as client:
            chk = client.exec_command(f"test -f {q_bak}", timeout=10.0)
            if chk.exit_code != 0:
                raise DeployError(f"Backup file not found on {self.device.name}: {bak_path}")

            stop_out = client.exec_command(stop_cmd, timeout=30.0).stdout if stop_cmd else None
            res = client.exec_command(
                f"cp -p {q_bak} {q_tmp} && mv -f {q_tmp} {q_target} && sync",
                timeout=30.0,
            )
            if res.exit_code != 0:
                client.exec_command(f"rm -f {q_tmp}", timeout=10.0)
                raise DeployError(f"Rollback failed (rc={res.exit_code}): {res.stdout}")

            start_out = client.exec_command(start_cmd, timeout=30.0).stdout if start_cmd else None
            return {
                "device": self.device.name,
                "remote_path": norm_remote,
                "restored_from": bak_path,
                "stop_output": stop_out,
                "start_output": start_out,
                "ok": True,
            }


@dataclass
class _TftpRunInfo:
    """单次 TFTP 执行返回的端口与耗时统计。"""

    port: int
    duration_sec: float
    retransmits: int
