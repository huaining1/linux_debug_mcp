"""局域网 Telnet 可达 SoC 设备高速并发扫描器。

核心能力：
- 自动探测本机活跃局域网网卡 IP 及子网掩码（Windows 基于 Win32 `iphlpapi.dll` `GetIpAddrTable`，
  Linux/macOS 基于 `ip`/`ifconfig`，零第三方依赖、跨中英文系统）；
- 安全边界：仅允许扫描 RFC1918 私有局域网与链路本地网段，单次主机上限 `/22`（1022 台），杜绝误扫公网；
- 多线程并发探测 TCP 23（可自定义端口），扫描一个 `/24` 网段（254 个 IP）仅需约 1~2 秒；
- 自动抓取 Telnet 欢迎 Banner（剥离 IAC 与 ANSI 转义符），匹配 `devices.yaml` 已有别名并猜测板卡类型；
- 支持可选 `--probe` 深度探测：利用已配置的凭据池（或显式账号密码）安全试登并采集 `uname -a` 与架构信息。
"""

from __future__ import annotations

import concurrent.futures
import ctypes
import ipaddress
import platform
import re
import socket
import struct
import subprocess
import time
from dataclasses import asdict, dataclass
from typing import Any

from soc_tools.core.config import (
    CredentialEntry,
    TelnetConfig,
    WorkspaceConfig,
    save_device_entry,
)
from soc_tools.core.telnet_client import TelnetClient, TelnetError, _IacParser, strip_ansi

# 单次扫描允许的最大主机数量（/22 = 1022 主机），防止超大网段阻塞
MAX_SCAN_HOSTS = 1022


class ScanError(RuntimeError):
    """网段解析失败或触发安全限制（如试图扫描公网/超大网段）时抛出。"""


@dataclass
class LocalInterfaceSubnet:
    """本机单张活动网卡的 IPv4 与所属子网信息。"""

    local_ip: str
    netmask: str
    subnet: str
    is_primary: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DiscoveredTelnetDevice:
    """扫描发现的一台开放 Telnet 端口的局域网设备。"""

    ip: str
    port: int
    latency_ms: float
    mac: str | None = None
    banner: str = ""
    matched_device: str | None = None
    matched_by: str | None = None  # "mac" 或 "ip"
    ip_changed: bool = False
    previous_ip: str | None = None
    guessed_hint: str | None = None
    # 以下字段仅在 probe_login=True 时填充
    login_probed: bool = False
    login_ok: bool = False
    matched_username: str | None = None
    credential_source: str | None = None
    uname: str | None = None
    detected_arch: str | None = None
    suggested_profile: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _read_arp_table_windows() -> dict[str, str]:
    """通过 Win32 `iphlpapi.dll` 的 `GetIpNetTable` 读取系统 ARP 邻居表（毫秒级，语言无关）。"""
    result: dict[str, str] = {}
    try:
        iphlpapi = ctypes.windll.iphlpapi  # type: ignore[attr-defined]
        size = ctypes.c_ulong(0)
        iphlpapi.GetIpNetTable(None, ctypes.byref(size), False)
        if size.value < 4:
            return result
        buf = ctypes.create_string_buffer(size.value)
        ret = iphlpapi.GetIpNetTable(buf, ctypes.byref(size), False)
        if ret != 0:
            return result

        raw = buf.raw
        num_entries = struct.unpack_from("<I", raw, 0)[0]
        # MIB_IPNETROW: dwIndex(4), dwPhysAddrLen(4), bPhysAddr(8), dwAddr(4), dwType(4) = 24B
        for i in range(num_entries):
            offset = 4 + i * 24
            if offset + 24 > len(raw):
                break
            _idx, phys_len, phys_bytes, dw_addr, entry_type = struct.unpack_from("<II8sII", raw, offset)
            # entry_type: 3=DYNAMIC, 4=STATIC
            if entry_type not in (3, 4) or phys_len != 6:
                continue
            mac_bytes = phys_bytes[:6]
            if mac_bytes == b"\x00" * 6 or mac_bytes == b"\xff" * 6:
                continue
            ip_str = socket.inet_ntoa(struct.pack("<I", dw_addr))
            mac_str = ":".join(f"{b:02x}" for b in mac_bytes)
            result[ip_str] = mac_str
    except Exception:
        pass
    return result


def _read_arp_table_posix() -> dict[str, str]:
    """在 Linux/WSL/macOS 上读取 `/proc/net/arp` 或 `arp -an` 获取局域网 IP -> MAC 映射。"""
    result: dict[str, str] = {}
    proc_arp = "/proc/net/arp"
    try:
        with open(proc_arp, encoding="utf-8", errors="replace") as fh:
            for line in fh.readlines()[1:]:
                parts = line.split()
                if len(parts) >= 4:
                    ip_str, _hw, flags, mac_str = parts[0], parts[1], parts[2], parts[3].lower()
                    if flags != "0x0" and mac_str not in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
                        result[ip_str] = mac_str
        if result:
            return result
    except OSError:
        pass

    try:
        proc = subprocess.run(["arp", "-an"], capture_output=True, text=True, timeout=5)
        if proc.returncode == 0:
            for m in re.finditer(
                r"\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F]{1,2}(?::[0-9a-fA-F]{1,2}){5})",
                proc.stdout,
            ):
                ip_str = m.group(1)
                mac_norm = ":".join(f"{int(x, 16):02x}" for x in m.group(2).split(":"))
                if mac_norm not in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
                    result[ip_str] = mac_norm
    except Exception:
        pass
    return result


def read_arp_table() -> dict[str, str]:
    """读取本机操作系统 ARP 缓存，返回 `{ipv4: 'aa:bb:cc:dd:ee:ff'}` 映射表。"""
    if platform.system() == "Windows":
        table = _read_arp_table_windows()
        if table:
            return table
        # 兜底：解析 `arp -a` 文本输出
        fallback: dict[str, str] = {}
        try:
            proc = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=5)
            for m in re.finditer(
                r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})",
                proc.stdout,
            ):
                mac_norm = m.group(2).replace("-", ":").lower()
                if mac_norm not in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
                    fallback[m.group(1)] = mac_norm
        except Exception:
            pass
        return fallback
    return _read_arp_table_posix()


def _detect_primary_local_ip() -> str | None:
    """探测默认路由出口对应的本机主网卡 IP（不实际发出网络包）。"""
    for probe_target in ("8.8.8.8", "192.168.1.1", "10.0.0.1"):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.connect((probe_target, 80))
            ip = sock.getsockname()[0]
            if ip and not ip.startswith("127.") and ip != "0.0.0.0":
                return ip
        except OSError:
            continue
        finally:
            sock.close()
    return None


def _list_ipv4_interfaces_windows() -> list[tuple[str, str]]:
    """通过 Win32 `iphlpapi.dll` 的 `GetIpAddrTable` 读取所有 IPv4 地址及子网掩码（语言无关）。"""
    iphlpapi = ctypes.windll.iphlpapi  # type: ignore[attr-defined]
    size = ctypes.c_ulong(0)
    # 首次调用查询所需缓冲区大小（返回 ERROR_INSUFFICIENT_BUFFER = 122）
    iphlpapi.GetIpAddrTable(None, ctypes.byref(size), False)
    if size.value < 4:
        return []

    buf = ctypes.create_string_buffer(size.value)
    ret = iphlpapi.GetIpAddrTable(buf, ctypes.byref(size), False)
    if ret != 0:
        return []

    raw = buf.raw
    num_entries = struct.unpack_from("<I", raw, 0)[0]
    entries: list[tuple[str, str]] = []
    # MIB_IPADDRROW 结构体：dwAddr(4), dwIndex(4), dwMask(4), dwBCastAddr(4), dwReasmSize(4), unused1(2), wType(2) = 24B
    for i in range(num_entries):
        offset = 4 + i * 24
        if offset + 24 > len(raw):
            break
        dw_addr, _dw_idx, dw_mask, _bcast, _reasm, _u1, _wtype = struct.unpack_from("<IIIIIHH", raw, offset)
        ip_str = socket.inet_ntoa(struct.pack("<I", dw_addr))
        mask_str = socket.inet_ntoa(struct.pack("<I", dw_mask))
        entries.append((ip_str, mask_str))
    return entries


def _list_ipv4_interfaces_posix() -> list[tuple[str, str]]:
    """在 Linux / WSL / macOS 上解析 `ip -4 -o addr show` 获取网卡 IP 与子网掩码。"""
    entries: list[tuple[str, str]] = []
    try:
        proc = subprocess.run(["ip", "-4", "-o", "addr", "show"], capture_output=True, text=True, timeout=5)
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                m = re.search(r"\binet\s+(\d+\.\d+\.\d+\.\d+)/(\d+)\b", line)
                if m:
                    ip_str, prefix = m.group(1), int(m.group(2))
                    net = ipaddress.IPv4Network(f"0.0.0.0/{prefix}")
                    entries.append((ip_str, str(net.netmask)))
            return entries
    except Exception:
        pass

    # 降级：仅返回默认出口 IP 按 /24 估算
    primary = _detect_primary_local_ip()
    if primary:
        entries.append((primary, "255.255.255.0"))
    return entries


def detect_local_subnets(*, include_link_local: bool = False) -> list[LocalInterfaceSubnet]:
    """发现本机所有有效的私有局域网 IPv4 子网，并将主路由网卡排在首位。"""
    raw_ifaces = (
        _list_ipv4_interfaces_windows() if platform.system() == "Windows" else _list_ipv4_interfaces_posix()
    )
    primary_ip = _detect_primary_local_ip()

    seen_subnets: set[str] = set()
    results: list[LocalInterfaceSubnet] = []
    for ip_str, mask_str in raw_ifaces:
        try:
            addr = ipaddress.IPv4Address(ip_str)
            if addr.is_loopback or addr.is_unspecified or addr.is_multicast:
                continue
            if addr.is_link_local and not include_link_local:
                continue
            if not (addr.is_private or (include_link_local and addr.is_link_local)):
                continue

            net = ipaddress.IPv4Network(f"{ip_str}/{mask_str}", strict=False)
            # 若某些虚拟网卡/企业网掩码大于 /22（例如 /16），自动收敛到本机所在的 /24 段落
            if net.prefixlen < 22:
                net = ipaddress.IPv4Network(f"{ip_str}/24", strict=False)
                mask_str = "255.255.255.0"

            cidr = str(net)
            if cidr in seen_subnets:
                continue
            seen_subnets.add(cidr)
            results.append(
                LocalInterfaceSubnet(
                    local_ip=ip_str,
                    netmask=mask_str,
                    subnet=cidr,
                    is_primary=(ip_str == primary_ip),
                )
            )
        except ValueError:
            continue

    # 主路由网卡优先，其次按 192.168.x -> 10.x -> 172.x 排序（通常虚拟网卡多为 172.x）
    def _sort_key(item: LocalInterfaceSubnet) -> tuple[int, int, str]:
        p_rank = 0 if item.is_primary else 1
        ip_rank = 0 if item.local_ip.startswith("192.168.") else (1 if item.local_ip.startswith("10.") else 2)
        return (p_rank, ip_rank, item.local_ip)

    results.sort(key=_sort_key)
    if results and not any(r.is_primary for r in results):
        results[0].is_primary = True
    return results


def parse_and_validate_subnet(subnet_str: str) -> ipaddress.IPv4Network:
    """解析用户显式传入的网段（支持 `192.168.1.0/24` 或 `192.168.1.111` 自动按 `/24` 展开），并校验安全边界。"""
    s = subnet_str.strip()
    if "/" not in s:
        s = f"{s}/24"
    try:
        net = ipaddress.IPv4Network(s, strict=False)
    except ValueError as exc:
        raise ScanError(f"Invalid IPv4 subnet '{subnet_str}': {exc}") from exc

    if not (net.is_private or net.is_link_local or net.is_loopback):
        raise ScanError(
            f"Refusing to scan non-private/public network '{net}'. Only LAN/private subnets are permitted."
        )
    host_count = max(0, net.num_addresses - 2) if net.prefixlen < 31 else net.num_addresses
    if host_count > MAX_SCAN_HOSTS:
        raise ScanError(
            f"Subnet '{net}' has {host_count} hosts (exceeds safety limit {MAX_SCAN_HOSTS}, max /22). "
            "Please narrow the CIDR (e.g. /24)."
        )
    return net


def _guess_hint_from_banner(banner: str) -> str | None:
    low = banner.lower()
    if "gx3201" in low or "nationalchip" in low or "csky" in low:
        return "nationalchip-gx3201h"
    if "t113" in low:
        return "allwinner-t113"
    if "v3s" in low:
        return "allwinner-v3s"
    if "buildroot" in low:
        return "buildroot-linux"
    if "openwrt" in low:
        return "openwrt"
    if "busybox" in low:
        return "busybox-linux"
    return None


def _detect_arch_from_uname(uname: str) -> str | None:
    low = uname.lower()
    if "csky" in low:
        return "csky-ck610"
    if "aarch64" in low or "arm64" in low:
        return "aarch64"
    if "armv7" in low:
        return "armv7-a"
    if "armv5" in low or "armv6" in low or "arm" in low:
        return "arm"
    if "mips" in low:
        return "mips"
    if "riscv" in low:
        return "riscv"
    if "x86_64" in low:
        return "x86_64"
    return None


def _suggest_profile(
    cfg: WorkspaceConfig | None, *, arch: str | None, banner: str, uname: str | None
) -> str | None:
    if cfg is None or not cfg.profiles:
        return None
    combined = f"{banner} {uname or ''}".lower()
    # 1. 关键词精确匹配（如 gx3201、t113、v3s）
    for pname in cfg.profiles:
        tokens = [t for t in re.split(r"[-_]", pname.lower()) if len(t) >= 3]
        if any(t in combined for t in tokens):
            return pname
    # 2. 按架构匹配
    if arch:
        for pname, prof in cfg.profiles.items():
            if prof.arch.lower() == arch.lower():
                return pname
    return None


def _probe_single_host(
    ip: str,
    port: int,
    *,
    connect_timeout: float,
    banner_timeout: float,
) -> DiscoveredTelnetDevice | None:
    """探测单个 IP 的 Telnet TCP 端口，若开放则抓取初始欢迎 Banner。"""
    t0 = time.monotonic()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(connect_timeout)
    try:
        err = sock.connect_ex((ip, port))
        if err != 0:
            return None
        latency_ms = round((time.monotonic() - t0) * 1000.0, 1)

        # 读取初始 Banner（自动剥离 IAC 控制序列并回发最小协商）
        iac = _IacParser()
        chunks: list[str] = []
        deadline = time.monotonic() + banner_timeout
        nudged = False
        while time.monotonic() < deadline:
            rem = max(0.05, deadline - time.monotonic())
            sock.settimeout(min(0.18, rem))
            try:
                raw = sock.recv(2048)
                if not raw:
                    break
                clean, reply = iac.feed(raw)
                if reply:
                    try:
                        sock.sendall(reply)
                    except OSError:
                        break
                if clean:
                    chunks.append(clean.decode("utf-8", errors="replace"))
                    joined = strip_ansi("".join(chunks))
                    # 读到常见登录/Shell 提示符即可提前结束等待，进一步提速
                    if re.search(r"(?i)(login|username|password)\s*:\s*$|[\#\$]\s*$", joined.strip()):
                        break
            except socket.timeout:
                if not chunks and not nudged:
                    try:
                        sock.sendall(b"\n")
                        nudged = True
                    except OSError:
                        break
                else:
                    break
            except OSError:
                break

        banner = strip_ansi("".join(chunks)).replace("\r\n", "\n").replace("\r", "\n").strip()
        # 压缩多行横幅为简明摘要
        banner_summary = " | ".join(line.strip() for line in banner.splitlines() if line.strip())[:160]
        return DiscoveredTelnetDevice(
            ip=ip,
            port=port,
            latency_ms=latency_ms,
            banner=banner_summary,
            guessed_hint=_guess_hint_from_banner(banner_summary),
        )
    except OSError:
        return None
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _probe_device_login(
    item: DiscoveredTelnetDevice,
    credentials: list[CredentialEntry],
    cfg: WorkspaceConfig | None,
) -> None:
    """使用有限的候选凭据试登已发现的 Telnet 设备，成功后提取 uname 与芯片架构。"""
    item.login_probed = True

    # 智能排序：已匹配 IP 的设备自身凭据排最前，其次为与 Banner 猜测模板同类型的设备凭据，大幅缩短试登耗时
    def _cred_priority(c: CredentialEntry) -> int:
        if c.label == "cli":
            return 0
        if item.matched_device and c.label == f"device:{item.matched_device}":
            return 1
        if item.guessed_hint and cfg is not None and c.label.startswith("device:"):
            dname = c.label.split(":", 1)[1]
            raw = cfg.devices.get(dname)
            if raw and raw.profile == item.guessed_hint:
                return 2
        return 3

    ordered = sorted(credentials, key=_cred_priority)

    # 最多尝试前 6 组去重凭据，避免高频登录尝试
    for cred in ordered[:6]:
        tcfg = TelnetConfig(
            port=item.port,
            username=cred.username,
            password=cred.password,
            connect_timeout=3.0,
            login_timeout=5.0,
            command_timeout=6.0,
        )
        try:
            with TelnetClient(item.ip, tcfg) as client:
                res = client.exec_command("uname -a", timeout=5.0)
                item.login_ok = True
                item.matched_username = cred.username
                item.credential_source = cred.label
                item.uname = res.stdout.strip()
                item.detected_arch = _detect_arch_from_uname(item.uname)
                item.suggested_profile = _suggest_profile(
                    cfg, arch=item.detected_arch, banner=item.banner, uname=item.uname
                )
                return
        except TelnetError:
            continue


def scan_telnet_devices(
    *,
    config: WorkspaceConfig | None = None,
    subnet: str | None = None,
    all_interfaces: bool = False,
    port: int = 23,
    timeout: float = 0.35,
    banner_timeout: float = 0.55,
    max_workers: int = 64,
    probe_login: bool = False,
    username: str | None = None,
    password: str | None = None,
    skip_local_ip: bool = True,
    sync_ips: bool = False,
) -> dict[str, Any]:
    """扫描本机局域网网段内所有开放 Telnet 端口的设备，读取 ARP 表 MAC 地址并返回结构化结果。"""
    t0 = time.monotonic()
    local_ifaces = detect_local_subnets()
    local_ips = {i.local_ip for i in local_ifaces}

    target_networks: list[ipaddress.IPv4Network] = []
    if subnet:
        target_networks.append(parse_and_validate_subnet(subnet))
    else:
        if not local_ifaces:
            raise ScanError(
                "Could not detect any active private IPv4 LAN interface on this machine. "
                "Please specify --subnet explicitly (e.g. --subnet 192.168.1.0/24)."
            )
        chosen = local_ifaces if all_interfaces else [local_ifaces[0]]
        for iface in chosen:
            target_networks.append(parse_and_validate_subnet(iface.subnet))

    host_ips: list[str] = []
    seen_hosts: set[str] = set()
    for net in target_networks:
        hosts_iter = net.hosts() if net.prefixlen < 31 else [net.network_address]
        for h in hosts_iter:
            s = str(h)
            if skip_local_ip and s in local_ips:
                continue
            if s not in seen_hosts:
                seen_hosts.add(s)
                host_ips.append(s)

    if len(host_ips) > MAX_SCAN_HOSTS:
        raise ScanError(
            f"Total target hosts ({len(host_ips)}) exceeds safety limit {MAX_SCAN_HOSTS}. "
            "Scan one subnet at a time via --subnet."
        )

    found: list[DiscoveredTelnetDevice] = []
    workers = max(1, min(max_workers, len(host_ips) or 1, 128))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futs = [
            pool.submit(_probe_single_host, ip, port, connect_timeout=timeout, banner_timeout=banner_timeout)
            for ip in host_ips
        ]
        for fut in concurrent.futures.as_completed(futs):
            res = fut.result()
            if res is not None:
                found.append(res)

    # TCP 探测完成后系统 ARP 缓存已刷新，一次性读取局域网 IP -> MAC 映射（毫秒级）
    arp_table = read_arp_table() if found else {}
    synced_devices: list[dict[str, Any]] = []

    for res in found:
        res.mac = arp_table.get(res.ip)
        if config is not None:
            # 优先按全球唯一的 MAC 地址认板子（即使板子 DHCP 换了 IP 也能准确识别！）
            mac_alias = config.find_device_by_mac(res.mac) if res.mac else None
            if mac_alias is not None:
                res.matched_device = mac_alias
                res.matched_by = "mac"
                old_ip = config.devices[mac_alias].ip.strip()
                if old_ip != res.ip:
                    res.ip_changed = True
                    res.previous_ip = old_ip
            else:
                ip_alias = config.find_device_by_ip(res.ip)
                if ip_alias is not None:
                    res.matched_device = ip_alias
                    res.matched_by = "ip"

            # 可选：自动把新 MAC 或 DHCP 变更后的新 IP 回写到 devices.yaml
            if sync_ips and config.config_path and res.matched_device:
                raw_entry = config.devices[res.matched_device]
                need_sync = res.ip_changed or (res.mac is not None and not raw_entry.mac)
                if need_sync:
                    save_device_entry(
                        res.matched_device,
                        config_path=config.config_path,
                        ip=res.ip,
                        mac=res.mac,
                    )
                    synced_devices.append(
                        {
                            "device": res.matched_device,
                            "ip": res.ip,
                            "previous_ip": res.previous_ip,
                            "mac": res.mac,
                        }
                    )

    # 按 IP 数值升序排列结果，便于人工和 AI 阅读
    found.sort(key=lambda d: int(ipaddress.IPv4Address(d.ip)))

    # 可选深度登录探测（仅对已发现开放 Telnet 的少量设备执行）
    if probe_login and found:
        creds = (
            config.collect_candidate_credentials(extra_user=username, extra_password=password)
            if config is not None
            else ([CredentialEntry(username=username, password=password or "", label="cli")] if username else [])
        )
        if creds:
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(found))) as pool:
                list(pool.map(lambda dev: _probe_device_login(dev, creds, config), found))

    payload: dict[str, Any] = {
        "ok": True,
        "local_interfaces": [i.to_dict() for i in local_ifaces],
        "scanned_subnets": [str(n) for n in target_networks],
        "scanned_hosts": len(host_ips),
        "port": port,
        "probe_login": probe_login,
        "found_count": len(found),
        "duration_sec": round(time.monotonic() - t0, 3),
        "devices": [d.to_dict() for d in found],
    }
    if sync_ips:
        payload["synced_devices"] = synced_devices
    return payload
