"""多 SoC 芯片模板（Profile）与设备清单配置模型及加载器。

支持：
- 按芯片架构定义共享模板（如全志 T113、V3s、国芯 GX3201H），单台设备按需覆盖字段；
- 环境变量占位符展开（如 `${SOC_PASS}` 或 `${SOC_PASS:-default}`），避免明文密码入库；
- 对外输出设备摘要时自动隐藏密码，防止敏感凭据泄露给 AI 模型或日志。
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field

# 匹配 ${VAR} 或 ${VAR:-default} 形式的环境变量占位符
ENV_VAR_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


class ConfigError(RuntimeError):
    """配置文件缺失、格式错误或设备/模板解析失败时抛出。"""


class TelnetConfig(BaseModel):
    """单台设备的 Telnet 登录与命令执行参数。"""

    port: int = 23
    username: str | None = "root"
    password: str | None = ""
    login_prompt: str = r"(?i)(login|username|user)\s*:\s*$"
    password_prompt: str = r"(?i)password\s*:\s*$"
    shell_prompt: str = r"[#\$]\s*$"
    connect_timeout: float = 10.0
    login_timeout: float = 15.0
    command_timeout: float = 60.0
    encoding: str = "utf-8"
    newline: str = "\n"


class TftpConfig(BaseModel):
    """TFTP 传输参数，支持内置临时服务与外部现有 TFTP 目录两种模式。"""

    mode: Literal["ephemeral", "external"] = "ephemeral"
    host_ip: str | None = None
    port: int = 0  # 0 表示自动绑定空闲高端口，避免与 TFTPSvr/tftpd64 冲突
    block_size: int = 4096  # BusyBox tftp -b 参数块大小
    supports_custom_port: bool = True  # 老旧 BusyBox 若不支持自定义端口可设为 False（强制走 69）
    supports_block_size: bool = True
    command_template_get: str | None = None  # 自定义拉取命令模板（非 BusyBox 语法时使用）
    command_template_put: str | None = None  # 自定义上传命令模板
    external_root: str | None = None  # mode=external 时指向外部 TFTP 根目录
    timeout: float = 120.0
    retransmit_timeout: float = 2.0
    max_retries: int = 6


class DeployConfig(BaseModel):
    """板端文件安全部署与防误操作护栏配置。"""

    staging_dir: str = "/tmp"
    # 允许写入的目录白名单前缀，防止 AI 误写关键系统路径
    allowed_write_prefixes: list[str] = Field(
        default_factory=lambda: [
            "/tmp",
            "/usr/bin",
            "/usr/sbin",
            "/usr/local",
            "/usr/lib",
            "/usr/lib32",
            "/lib",
            "/opt",
            "/mnt",
            "/data",
            "/userdata",
            "/etc",
            "/root",
            "/home",
            "/app",
            "/var",
        ]
    )
    # 禁止直接覆盖的目录精确路径
    forbidden_exact_paths: list[str] = Field(
        default_factory=lambda: [
            "/",
            "/bin",
            "/sbin",
            "/usr",
            "/usr/bin",
            "/usr/sbin",
            "/usr/lib",
            "/etc",
            "/lib",
            "/dev",
            "/proc",
            "/sys",
            "/tmp",
        ]
    )
    verify_checksum: bool = True  # 传输后自动校验 md5sum（若缺失则回退为字节大小校验）
    backup_suffix: str = ".bak"
    sync_after_update: bool = True  # 更新完成后执行 sync 落盘防掉电丢失


class GdbBackendConfig(BaseModel):
    """交叉 GDB 后端配置，支持 local / wsl / ssh（含反向端口隧道）三种运行方式。"""

    backend: Literal["local", "wsl", "ssh"] = "local"
    gdb_path: str = "gdb-multiarch"
    mi_version: Literal["mi2", "mi3"] = "mi2"  # 默认 mi2，兼容老版 C-SKY 与新版 ARM GDB
    wsl_distro: str | None = None
    ssh_host: str | None = None
    ssh_port: int = 22
    ssh_identity_file: str | None = None
    ssh_reverse_tunnel: bool = False  # 编译机与板子不同网段时启用 SSH -R 反向隧道
    sysroot: str | None = None
    solib_search_paths: list[str] = Field(default_factory=list)
    init_commands: list[str] = Field(
        default_factory=lambda: [
            "set pagination off",
            "set confirm off",
            "set print pretty on",
        ]
    )
    gdbserver_remote_path: str = "/tmp/gdbserver"
    gdbserver_local_path: str | None = None  # 板端缺失 gdbserver 时自动 TFTP 推送此文件
    gdbserver_port: int = 2345


class ChipProfile(BaseModel):
    """芯片级共享配置模板（如 allwinner-t113 / nationalchip-gx3201h）。"""

    arch: str = "generic"
    description: str = ""
    telnet: dict[str, Any] = Field(default_factory=dict)
    tftp: dict[str, Any] = Field(default_factory=dict)
    deploy: dict[str, Any] = Field(default_factory=dict)
    gdb: dict[str, Any] = Field(default_factory=dict)


class RawDeviceEntry(BaseModel):
    """YAML 中声明的原始单设备配置项。"""

    ip: str
    profile: str | None = None
    arch: str | None = None
    description: str = ""
    tags: list[str] = Field(default_factory=list)
    telnet: dict[str, Any] = Field(default_factory=dict)
    tftp: dict[str, Any] = Field(default_factory=dict)
    deploy: dict[str, Any] = Field(default_factory=dict)
    gdb: dict[str, Any] = Field(default_factory=dict)


class ResolvedDevice(BaseModel):
    """完成模板继承与字段合并后的最终设备配置。"""

    name: str
    ip: str
    arch: str = "generic"
    profile: str | None = None
    description: str = ""
    tags: list[str] = Field(default_factory=list)
    telnet: TelnetConfig = Field(default_factory=TelnetConfig)
    tftp: TftpConfig = Field(default_factory=TftpConfig)
    deploy: DeployConfig = Field(default_factory=DeployConfig)
    gdb: GdbBackendConfig = Field(default_factory=GdbBackendConfig)

    def public_summary(self) -> dict[str, Any]:
        """返回可安全展示给大模型或日志的设备摘要信息（不包含密码）。"""
        return {
            "name": self.name,
            "ip": self.ip,
            "arch": self.arch,
            "profile": self.profile,
            "description": self.description,
            "tags": self.tags,
            "telnet_port": self.telnet.port,
            "telnet_username": self.telnet.username,
            "tftp_mode": self.tftp.mode,
            "tftp_port": self.tftp.port,
            "gdb_backend": self.gdb.backend,
            "gdb_path": self.gdb.gdb_path,
            "gdbserver_port": self.gdb.gdbserver_port,
        }


class WorkspaceConfig(BaseModel):
    """工作区顶层配置对象，管理全部芯片模板与设备清单。"""

    default_device: str | None = None
    profiles: dict[str, ChipProfile] = Field(default_factory=dict)
    devices: dict[str, RawDeviceEntry] = Field(default_factory=dict)
    config_path: Path | None = None

    def resolve_device(self, name: str | None = None) -> ResolvedDevice:
        """按设备别名解析最终配置；若未指定则回退到 default_device 或唯一设备。"""
        target = name or self.default_device
        if not target:
            if len(self.devices) == 1:
                target = next(iter(self.devices.keys()))
            else:
                raise ConfigError(
                    "No device name provided and no default_device configured. "
                    f"Available devices: {', '.join(self.devices.keys()) or '(none)'}"
                )
        if target not in self.devices:
            raise ConfigError(
                f"Unknown device '{target}'. Available devices: {', '.join(self.devices.keys()) or '(none)'}"
            )

        raw = self.devices[target]
        profile_obj: ChipProfile | None = None
        if raw.profile:
            if raw.profile not in self.profiles:
                raise ConfigError(
                    f"Device '{target}' references unknown profile '{raw.profile}'. "
                    f"Available profiles: {', '.join(self.profiles.keys()) or '(none)'}"
                )
            profile_obj = self.profiles[raw.profile]

        # 按“芯片模板默认值 -> 单设备覆盖值”进行深度合并
        def merge_section(section: str, model_cls: type[BaseModel]) -> Any:
            merged: dict[str, Any] = {}
            if profile_obj is not None:
                merged = _deep_merge(merged, getattr(profile_obj, section))
            merged = _deep_merge(merged, getattr(raw, section))
            return model_cls.model_validate(merged)

        arch = raw.arch or (profile_obj.arch if profile_obj else "generic")
        description = raw.description or (profile_obj.description if profile_obj else "")

        return ResolvedDevice(
            name=target,
            ip=raw.ip,
            arch=arch,
            profile=raw.profile,
            description=description,
            tags=list(raw.tags),
            telnet=merge_section("telnet", TelnetConfig),
            tftp=merge_section("tftp", TftpConfig),
            deploy=merge_section("deploy", DeployConfig),
            gdb=merge_section("gdb", GdbBackendConfig),
        )

    def list_devices(self) -> list[ResolvedDevice]:
        """返回配置中所有已解析设备的列表。"""
        return [self.resolve_device(name) for name in self.devices]


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """递归合并两个字典，override 中的同名键优先。"""
    out = dict(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def _expand_env(value: Any) -> Any:
    """递归展开配置中的 `${ENV_VAR}` 环境变量占位符。"""
    if isinstance(value, str):
        def _repl(match: re.Match[str]) -> str:
            var_name = match.group(1)
            default_val = match.group(2)
            env_val = os.environ.get(var_name)
            if env_val is not None:
                return env_val
            if default_val is not None:
                return default_val
            return ""

        return ENV_VAR_PATTERN.sub(_repl, value)
    if isinstance(value, dict):
        return {k: _expand_env(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_expand_env(v) for v in value]
    return value


def find_config_path(explicit_path: str | Path | None = None) -> Path:
    """按优先级查找 devices.yaml：显式参数 > SOC_TOOLS_CONFIG > 当前目录 > 用户主目录。"""
    candidates: list[Path] = []
    if explicit_path:
        p = Path(explicit_path).expanduser()
        if not p.exists():
            raise ConfigError(f"Config file not found: {p}")
        return p.resolve()

    env_path = os.environ.get("SOC_TOOLS_CONFIG")
    if env_path:
        p = Path(env_path).expanduser()
        if p.exists():
            return p.resolve()
        raise ConfigError(f"SOC_TOOLS_CONFIG points to non-existent file: {p}")

    cwd = Path.cwd()
    candidates.extend(
        [
            cwd / "devices.yaml",
            cwd / "devices.local.yaml",
            cwd / "configs" / "devices.yaml",
            Path.home() / ".soc-tools" / "devices.yaml",
        ]
    )
    for candidate in candidates:
        if candidate.exists():
            return candidate.resolve()

    searched = "\n  - ".join(str(c) for c in candidates)
    raise ConfigError(
        "No devices.yaml configuration file found. Searched:\n"
        f"  - {searched}\n"
        "Copy configs/devices.example.yaml to devices.yaml (or ~/.soc-tools/devices.yaml) "
        "and fill in your board IP and credentials."
    )


def load_config(explicit_path: str | Path | None = None) -> WorkspaceConfig:
    """加载、展开环境变量并校验 YAML 设备配置文件。"""
    path = find_config_path(explicit_path)
    try:
        raw_text = path.read_text(encoding="utf-8")
        data = yaml.safe_load(raw_text) or {}
    except Exception as exc:
        raise ConfigError(f"Failed to parse config file {path}: {exc}") from exc

    if not isinstance(data, dict):
        raise ConfigError(f"Config root in {path} must be a YAML mapping.")

    expanded = _expand_env(data)
    try:
        cfg = WorkspaceConfig.model_validate(expanded)
    except Exception as exc:
        raise ConfigError(f"Invalid configuration schema in {path}: {exc}") from exc

    cfg.config_path = path
    return cfg
