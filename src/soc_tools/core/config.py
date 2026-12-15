"""多 SoC 芯片模板（Profile）与设备清单配置模型、加载器与免手改写入工具。

支持：
- 按芯片架构定义共享模板（如全志 T113、V3s、国芯 GX3201H），单台设备按需覆盖字段；
- 免手改配置：支持直接传入设备 IP（自动复用已匹配 IP 的配置或按 `--profile`/`--user`/`--password` 动态构建临时设备对象），
  也支持在已有别名上通过 `--ip` 临时覆写变更后的 DHCP IP；
- 支持命令行/Agent 以编程方式增删改 `devices.yaml`（自动生成 `.bak` 备份）；
- 环境变量占位符展开（如 `${SOC_PASS}` 或 `${SOC_PASS:-default}`），对外摘要自动脱敏。
"""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field

# 匹配 ${VAR} 或 ${VAR:-default} 形式的环境变量占位符
ENV_VAR_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


class ConfigError(RuntimeError):
    """配置文件缺失、格式错误或设备/模板解析失败时抛出。"""


def is_ipv4_address(value: str | None) -> bool:
    """判断给定字符串是否为合法 IPv4 地址。"""
    if not value:
        return False
    try:
        ipaddress.IPv4Address(value.strip())
        return True
    except ValueError:
        return False


MAC_ADDR_RE = re.compile(r"^[0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5}$")


def normalize_mac(value: str | None) -> str | None:
    """校验并统一规范化 MAC 地址为小写冒号分隔格式（如 `aa:bb:cc:dd:ee:ff`）。"""
    if value is None:
        return None
    s = value.strip()
    if not s:
        return None
    if not MAC_ADDR_RE.match(s):
        raise ConfigError(f"Invalid MAC address format: {value!r} (expected e.g. aa:bb:cc:dd:ee:ff)")
    return s.replace("-", ":").lower()


class CredentialEntry(BaseModel):
    """扫描自动探测或临时直连时使用的候选登录凭据。"""

    username: str = "root"
    password: str = ""
    label: str = ""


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
    mac: str | None = None
    profile: str | None = None
    arch: str | None = None
    description: str = ""
    tags: list[str] = Field(default_factory=list)
    telnet: dict[str, Any] = Field(default_factory=dict)
    tftp: dict[str, Any] = Field(default_factory=dict)
    deploy: dict[str, Any] = Field(default_factory=dict)
    gdb: dict[str, Any] = Field(default_factory=dict)


class ResolvedDevice(BaseModel):
    """完成模板继承与运行时覆盖合并后的最终设备配置。"""

    name: str
    ip: str
    mac: str | None = None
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
            "mac": self.mac,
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
    """工作区顶层配置对象，管理全部芯片模板、候选凭据池与设备清单。"""

    default_device: str | None = None
    credentials_pool: list[CredentialEntry] = Field(default_factory=list)
    profiles: dict[str, ChipProfile] = Field(default_factory=dict)
    devices: dict[str, RawDeviceEntry] = Field(default_factory=dict)
    config_path: Path | None = None

    def find_device_by_ip(self, ip: str) -> str | None:
        """根据 IP 反查配置中已登记的设备别名（未命中返回 None）。"""
        target_ip = ip.strip()
        for name, entry in self.devices.items():
            if entry.ip.strip() == target_ip:
                return name
        return None

    def find_device_by_mac(self, mac: str | None) -> str | None:
        """根据规范化后的 MAC 地址反查配置中已登记的设备别名（适配多台同款板子 DHCP 换 IP）。"""
        if not mac:
            return None
        try:
            target_mac = normalize_mac(mac)
        except ConfigError:
            return None
        if not target_mac:
            return None
        for name, entry in self.devices.items():
            if entry.mac:
                try:
                    if normalize_mac(entry.mac) == target_mac:
                        return name
                except ConfigError:
                    continue
        return None

    def collect_candidate_credentials(
        self,
        *,
        extra_user: str | None = None,
        extra_password: str | None = None,
    ) -> list[CredentialEntry]:
        """收集去重后的候选登录凭据（命令行显式传入 > credentials_pool > 已配置设备/模板）。"""
        seen: set[tuple[str, str]] = set()
        result: list[CredentialEntry] = []

        def _add(user: str | None, pwd: str | None, label: str) -> None:
            if not user:
                return
            p = "" if pwd is None else pwd
            key = (user, p)
            if key not in seen:
                seen.add(key)
                result.append(CredentialEntry(username=user, password=p, label=label))

        if extra_user is not None:
            _add(extra_user, extra_password, "cli")

        for item in self.credentials_pool:
            _add(item.username, item.password, item.label or "pool")

        for name in self.devices:
            dev = self.resolve_device(name)
            _add(dev.telnet.username, dev.telnet.password, f"device:{name}")

        for pname, prof in self.profiles.items():
            t = prof.telnet or {}
            if t.get("username"):
                _add(str(t.get("username")), str(t.get("password", "")), f"profile:{pname}")

        return result

    def _merge_profile_and_raw(
        self,
        *,
        name: str,
        ip: str,
        profile_name: str | None,
        raw: RawDeviceEntry | None,
        username: str | None = None,
        password: str | None = None,
        telnet_port: int | None = None,
    ) -> ResolvedDevice:
        profile_obj: ChipProfile | None = None
        if profile_name:
            if profile_name not in self.profiles:
                raise ConfigError(
                    f"Device '{name}' references unknown profile '{profile_name}'. "
                    f"Available profiles: {', '.join(self.profiles.keys()) or '(none)'}"
                )
            profile_obj = self.profiles[profile_name]

        def merge_section(section: str, model_cls: type[BaseModel], extra: dict[str, Any] | None = None) -> Any:
            merged: dict[str, Any] = {}
            if profile_obj is not None:
                merged = _deep_merge(merged, getattr(profile_obj, section))
            if raw is not None:
                merged = _deep_merge(merged, getattr(raw, section))
            if extra:
                merged = _deep_merge(merged, extra)
            return model_cls.model_validate(merged)

        telnet_override: dict[str, Any] = {}
        if username is not None:
            telnet_override["username"] = username
        if password is not None:
            telnet_override["password"] = password
        if telnet_port is not None:
            telnet_override["port"] = telnet_port

        arch = (raw.arch if raw and raw.arch else None) or (profile_obj.arch if profile_obj else "generic")
        description = (raw.description if raw and raw.description else None) or (
            profile_obj.description if profile_obj else f"Ad-hoc SoC device ({ip})"
        )

        return ResolvedDevice(
            name=name,
            ip=ip,
            mac=normalize_mac(raw.mac) if (raw and raw.mac) else None,
            arch=arch,
            profile=profile_name,
            description=description,
            tags=list(raw.tags) if raw else ["adhoc"],
            telnet=merge_section("telnet", TelnetConfig, telnet_override),
            tftp=merge_section("tftp", TftpConfig),
            deploy=merge_section("deploy", DeployConfig),
            gdb=merge_section("gdb", GdbBackendConfig),
        )

    def resolve_device(
        self,
        name: str | None = None,
        *,
        ip: str | None = None,
        profile: str | None = None,
        username: str | None = None,
        password: str | None = None,
        telnet_port: int | None = None,
    ) -> ResolvedDevice:
        """按设备别名或直接 IP 解析最终配置，并应用命令行/MCP 运行时覆盖参数。

        免手改配置优先级：
        1. 若 `name` 本身是 IPv4 地址（如 `192.168.1.105`）：
           - 若 `devices.yaml` 中已有同 IP 设备且未强制更换 profile，则自动继承其完整配置；
           - 否则按 `profile` + `username`/`password` 动态生成临时设备对象，完全无需修改 YAML。
        2. 若 `name` 是已登记设备别名，则加载其配置并允许通过 `ip`/`profile`/`username`/`password` 临时覆盖。
        """
        target = name
        if not target and ip and is_ipv4_address(ip):
            target = ip.strip()

        if not target:
            target = self.default_device
            if not target:
                if len(self.devices) == 1:
                    target = next(iter(self.devices.keys()))
                else:
                    raise ConfigError(
                        "No device name or IP provided and no default_device configured. "
                        f"Available devices: {', '.join(self.devices.keys()) or '(none)'}"
                    )

        # 情况 1：直接传入 IPv4 地址（免手动改 devices.yaml）
        if is_ipv4_address(target):
            target_ip = ip.strip() if (ip and is_ipv4_address(ip)) else target.strip()
            matched_alias = self.find_device_by_ip(target_ip)
            if matched_alias is not None:
                raw = self.devices[matched_alias]
                eff_profile = profile or raw.profile
                return self._merge_profile_and_raw(
                    name=matched_alias,
                    ip=target_ip,
                    profile_name=eff_profile,
                    raw=raw,
                    username=username,
                    password=password,
                    telnet_port=telnet_port,
                )
            return self._merge_profile_and_raw(
                name=f"ip-{target_ip}",
                ip=target_ip,
                profile_name=profile,
                raw=None,
                username=username,
                password=password,
                telnet_port=telnet_port,
            )

        # 情况 2：传入已配置的设备别名
        if target not in self.devices:
            raise ConfigError(
                f"Unknown device '{target}'. Pass a configured alias ({', '.join(self.devices.keys()) or 'none'}) "
                "or pass a direct IPv4 address (e.g. 192.168.1.105)."
            )

        raw = self.devices[target]
        eff_ip = ip.strip() if ip else raw.ip
        eff_profile = profile or raw.profile
        return self._merge_profile_and_raw(
            name=target,
            ip=eff_ip,
            profile_name=eff_profile,
            raw=raw,
            username=username,
            password=password,
            telnet_port=telnet_port,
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
        "Copy configs/devices.example.yaml to devices.yaml (or ~/.soc-tools/devices.yaml), "
        "or pass a direct device IPv4 address with --user/--password."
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


def load_config_or_empty(explicit_path: str | Path | None = None) -> WorkspaceConfig:
    """尝试加载配置文件；若用户未显式指定且磁盘上尚无 `devices.yaml`，返回空配置以支持零配置直接按 IP 运行。"""
    if explicit_path:
        return load_config(explicit_path)
    try:
        return load_config(None)
    except ConfigError:
        return WorkspaceConfig()


def _resolve_writable_config_path(explicit_path: str | Path | None = None) -> Path:
    """确定写入更新时的目标 devices.yaml 路径（优先复用已有配置，否则默认创建当前目录 devices.yaml）。"""
    if explicit_path:
        return Path(explicit_path).expanduser().resolve()
    try:
        return find_config_path(None)
    except ConfigError:
        return (Path.cwd() / "devices.yaml").resolve()


def save_device_entry(
    alias: str,
    *,
    config_path: str | Path | None = None,
    ip: str | None = None,
    mac: str | None = None,
    profile: str | None = None,
    arch: str | None = None,
    description: str | None = None,
    username: str | None = None,
    password: str | None = None,
    telnet_port: int | None = None,
    set_default: bool = False,
) -> tuple[Path, dict[str, Any]]:
    """以编程方式向 devices.yaml 新增或更新一台设备（免手工编辑 YAML，写入前自动备份 .bak）。"""
    if not alias or is_ipv4_address(alias):
        raise ConfigError(f"Device alias must be a non-empty symbolic name (not raw IP): {alias!r}")

    target_path = _resolve_writable_config_path(config_path)
    raw_data: dict[str, Any] = {}
    if target_path.exists():
        loaded = yaml.safe_load(target_path.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            raw_data = loaded

    devices = raw_data.setdefault("devices", {})
    if not isinstance(devices, dict):
        devices = {}
        raw_data["devices"] = devices

    entry = dict(devices.get(alias) or {})
    if ip is not None:
        if not is_ipv4_address(ip):
            raise ConfigError(f"Invalid IPv4 address: {ip!r}")
        entry["ip"] = ip.strip()
    elif "ip" not in entry:
        raise ConfigError(f"Creating new device '{alias}' requires --ip <ipv4>.")

    if mac is not None:
        norm_mac = normalize_mac(mac)
        if norm_mac:
            entry["mac"] = norm_mac

    if profile is not None:
        entry["profile"] = profile
    if arch is not None:
        entry["arch"] = arch
    if description is not None:
        entry["description"] = description

    telnet_sec = dict(entry.get("telnet") or {})
    if username is not None:
        telnet_sec["username"] = username
    if password is not None:
        telnet_sec["password"] = password
    if telnet_port is not None:
        telnet_sec["port"] = telnet_port
    if telnet_sec:
        entry["telnet"] = telnet_sec

    devices[alias] = entry
    if set_default or not raw_data.get("default_device"):
        raw_data["default_device"] = alias

    # 写盘前先在内存中完成全量 Schema 与模板引用校验，杜绝非法参数污染磁盘上的 devices.yaml
    expanded = _expand_env(raw_data)
    try:
        validated_cfg = WorkspaceConfig.model_validate(expanded)
        summary = validated_cfg.resolve_device(alias).public_summary()
    except Exception as exc:
        raise ConfigError(f"Invalid device configuration for '{alias}': {exc}") from exc

    target_path.parent.mkdir(parents=True, exist_ok=True)
    if target_path.exists():
        shutil.copy2(target_path, target_path.with_suffix(target_path.suffix + ".bak"))
    target_path.write_text(
        yaml.safe_dump(raw_data, sort_keys=False, allow_unicode=True),
        encoding="utf-8",
    )

    return target_path, summary


def remove_device_entry(alias: str, *, config_path: str | Path | None = None) -> Path:
    """从 devices.yaml 中删除指定设备别名。"""
    target_path = find_config_path(config_path)
    raw_data = yaml.safe_load(target_path.read_text(encoding="utf-8")) or {}
    devices = raw_data.get("devices")
    if not isinstance(devices, dict) or alias not in devices:
        raise ConfigError(f"Device '{alias}' not found in {target_path}.")

    del devices[alias]
    if raw_data.get("default_device") == alias:
        raw_data["default_device"] = next(iter(devices.keys()), None)

    shutil.copy2(target_path, target_path.with_suffix(target_path.suffix + ".bak"))
    target_path.write_text(
        yaml.safe_dump(raw_data, sort_keys=False, allow_unicode=True),
        encoding="utf-8",
    )
    return target_path
